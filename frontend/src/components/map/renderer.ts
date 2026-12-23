// Boresight High-DPI Canvas + SVG Radial-Dial Atlas Renderer
// Supports all 4 views: Vulnerabilities, Programs, CVEs, and Attack-Chains.
import { SEVERITIES } from "@/lib/taxonomy";
import { clip, money, num, plural } from "@/lib/format";
import { DISC, GEO_V, TAU, angDiff, cubicAt, quadAt } from "./layout";
import type { CNode, Dial, Focus, Geo, Lens, Model, Node, PNode, RNode, WNode, XNode } from "./layout";

export type MapRefs = {
  focus: { current: Focus };
  lens: { current: Lens };
  colPage: { current: number };
  dataVer: { current: number };
  drawerOpen: { current: boolean };
  footprint: { current: Map<WNode, number[]> };
};

export type MapHooks = {
  setFocus: (n: Node | null) => void;
  stepOut: () => void;
  open: (path: string) => void;
  onCoords?: (x: number, y: number, inside: boolean) => void;
};

// Boresight Canonical Color Tokens (docs/BRANDING.md §3.1)
const BG = "#11110e";
const INK = "239,230,208";
const SIGNAL = "255,98,46";
const KEV = "255,59,48";
const AMBER = "230,168,58";
const LOCAL = "94,201,139";

// Severity dot RGB + base alpha (0=none, 1=low, 2=medium, 3=high, 4=critical)
const SEV_RGB = ["105,99,84", "145,138,119", AMBER, SIGNAL, KEV] as const;
const SEV_ALPHA = [0.48, 0.72, 0.88, 0.96, 1.0] as const;

const PANEL = 436;
const SPEED = 128;
const ROW = 31;

const ss = (a: number, b: number, x: number) => {
  const t = Math.max(0, Math.min(1, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};
const hash = (i: number) => {
  const v = Math.sin(i * 127.1 + 311.7) * 43758.5453;
  return v - Math.floor(v);
};

export const namesPerPage = (h: number) => Math.max(4, Math.min(13, Math.floor((h - 210) / ROW))) * 2;

export function startMap(
  cv: HTMLCanvasElement,
  svg: SVGSVGElement,
  model: Model,
  refs: MapRefs,
  hooks: MapHooks,
): () => void {
  const g = cv.getContext("2d")!;
  const { progs, ring, orbits } = model;
  const vuln: Dial = {
    classes: model.classes,
    weaks: model.weaks,
    links: model.links,
    rb: model.rb,
    gap: model.gap,
    geo: GEO_V,
    kind: "v",
  };

  let { classes, weaks, links, rb, gap } = vuln;
  let G: Geo = GEO_V;
  let kind: Dial["kind"] = "v";
  let isCve = false;
  let isIndex = false;
  let isProg = false;
  let isChains = false;
  let noun = "report";
  let maxLink = Math.max(1, ...links.map((l) => l.n));

  const setDial = () => {
    const lens = refs.lens.current;
    const d =
      lens === "cves"
        ? refs.focus.current.group?.sub ?? model.cve
        : lens === "programs"
          ? refs.focus.current.group?.sub ?? model.programs
          : lens === "chains"
            ? model.chains
            : vuln;
    if (d.classes === classes) return;
    ({ classes, weaks, links, rb, gap } = d);
    G = d.geo;
    kind = d.kind;
    isCve = kind === "c" || kind === "y";
    isIndex = kind === "p" || kind === "y";
    isProg = kind === "s";
    isChains = kind === "x";
    noun = isCve ? "CVE" : isChains ? "chain" : "report";
    maxLink = Math.max(1, ...links.map((l) => l.n));
  };

  let ringSpin = 0;
  let ringNow: { c: RNode; x: number; y: number }[] = [];
  const orbiters = progs.filter((p) => p.logo).slice(0, 36);
  let orbit = 0;
  let dtNow = 0;
  let orbitNow: { p: PNode; x: number; y: number }[] = [];
  const ORBIT = 214;
  const WIN = 0.5;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const family = getComputedStyle(document.body).fontFamily;

  type Cam = { x: number; y: number; s: number; rot: number; ax: number; ay: number };
  const cam: Cam = { x: 0, y: 0, s: 1, rot: 0, ax: 0, ay: 0 };
  const tgt: Cam = { ...cam };
  let W = 0;
  let H = 0;
  let dpr = 1;
  let s0 = 1;
  let rotNow = 0;
  let cosR = 1;
  let sinR = 0;
  let hover: Node | null = null;
  let mouse = { x: -1, y: -1 };
  let drag: { x: number; y: number; cx: number; cy: number } | null = null;
  let moved = false;
  let lastFocus: Focus | null = null;
  let lastDial: CNode[] | null = null;
  let lastDrawer = false;
  let raf = 0;
  let last = 0;
  let born = 0;
  let now = 0;

  let introTop = 0;
  const wide = () => W > 920;
  const panelOpen = () => {
    const f = refs.focus.current;
    return !!(f.cls || f.prog || f.group || refs.drawerOpen.current);
  };
  const S = (x: number, y: number): [number, number] => {
    const xr = x * cosR - y * sinR;
    const yr = x * sinR + y * cosR;
    return [(xr - cam.x) * cam.s + cam.ax, (yr - cam.y) * cam.s + cam.ay];
  };
  const P = (r: number, a: number) => S(Math.cos(a) * r, Math.sin(a) * r);
  const unS = (mx: number, my: number): [number, number] => {
    const xr = (mx - cam.ax) / cam.s + cam.x;
    const yr = (my - cam.ay) / cam.s + cam.y;
    return [xr * cosR + yr * sinR, -xr * sinR + yr * cosR];
  };
  const stage = () => {
    const open = panelOpen();
    if (wide()) return { x0: 0, x1: open ? W - PANEL : W, y0: 76, y1: H - (open ? 30 : 96) };
    return { x0: 0, x1: W, y0: 96, y1: open ? H * 0.48 : introTop };
  };
  const dialScale = (st: { x0: number; x1: number; y0: number; y1: number }, radius = rb, extra = 0) => {
    const padX = wide() ? 176 + extra : 8;
    const padY = wide() ? 42 : 10;
    return Math.max(
      0.05,
      Math.min((st.x1 - st.x0 - 2 * padX) / (2 * radius), (st.y1 - st.y0 - 2 * padY) / (2 * radius)),
    );
  };
  const near = (rot: number) => rot + TAU * Math.round((cam.rot - rot) / TAU);

  const retarget = () => {
    setDial();
    const f = refs.focus.current;
    const st = stage();
    const cx = (st.x0 + st.x1) / 2;
    const cy = (st.y0 + st.y1) / 2;
    if (f.weak && !f.weak.flat && !isChains) {
      const w = f.weak;
      const rot = near(-Math.PI / 2 - w.cls.a);
      const a = w.a + rot;
      const room = wide()
        ? Math.min(205, Math.max(105, (st.x1 - st.x0) / 2 - 335), (st.y1 - st.y0 - 120) / 2)
        : Math.min((W - 50) / 2, (st.y1 - st.y0 - 70) / 2);
      Object.assign(tgt, {
        x: Math.cos(a) * w.discAt,
        y: Math.sin(a) * w.discAt,
        s: Math.min(5.5, room / Math.max(20, w.discR)),
        rot,
        ax: cx,
        ay: cy + 16,
      });
    } else if (f.cls && !isChains) {
      const c = f.cls;
      const rot = near((wide() ? Math.PI : -Math.PI / 2) - c.a);
      let x0 = Infinity;
      let x1 = -Infinity;
      let y0 = Infinity;
      let y1 = -Infinity;
      const grow = (x: number, y: number) => {
        x0 = Math.min(x0, x);
        x1 = Math.max(x1, x);
        y0 = Math.min(y0, y);
        y1 = Math.max(y1, y);
      };
      for (const w of c.weaks) {
        const a = w.a + rot;
        const ux = Math.cos(a);
        const uy = Math.sin(a);
        const half = (w.cols * G.PITCH * w.pk) / 2;
        for (const r of [G.R0 - 4, w.tip + 4]) {
          for (const sg of [-1, 1]) {
            grow(ux * r - uy * half * sg, uy * r + ux * half * sg);
          }
        }
      }
      const na = c.a + rot;
      const nx = Math.cos(na) * G.R1;
      const ny = Math.sin(na) * G.R1;
      grow(nx - c.r - 4, ny - c.r - 4);
      grow(nx + c.r + 4, ny + c.r + 4);
      for (const da of [-c.span / 2, 0, c.span / 2]) {
        grow(Math.cos(na + da) * (c.tip + 16), Math.sin(na + da) * (c.tip + 16));
      }
      const box = wide()
        ? { x0: st.x0 + 306, x1: st.x1 - 104, y0: st.y0 + 30, y1: st.y1 - 58 }
        : { x0: st.x0 + 16, x1: st.x1 - 16, y0: st.y0 + 26, y1: st.y1 - 40 };
      const sc = Math.min((box.x1 - box.x0) / Math.max(10, x1 - x0), (box.y1 - box.y0) / Math.max(10, y1 - y0), 3.6);
      Object.assign(tgt, {
        x: (x0 + x1) / 2,
        y: (y0 + y1) / 2,
        s: sc,
        rot,
        ax: (box.x0 + box.x1) / 2,
        ay: (box.y0 + box.y1) / 2,
      });
    } else if (f.cls && isChains) {
      // Attack-Chains lens keeps the whole chord web visible while rotating selected class to top!
      const rot = near(-Math.PI / 2 - f.cls.a);
      Object.assign(tgt, {
        x: 0,
        y: 0,
        s: dialScale(st, rb, -20),
        rot,
        ax: cx,
        ay: cy,
      });
    } else {
      Object.assign(tgt, {
        x: 0,
        y: 0,
        s: dialScale(st, rb, isCve ? -80 : kind !== "v" ? -50 : W >= 1280 && !panelOpen() ? 66 : 0),
        rot: near(0),
        ax: cx,
        ay: cy,
      });
    }
  };

  const size = () => {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth;
    H = window.innerHeight;
    cv.width = W * dpr;
    cv.height = H * dpr;
    introTop = (document.querySelector("section")?.getBoundingClientRect().top || H - 194) - 6;
    s0 = dialScale(
      wide() ? { x0: 0, x1: W, y0: 76, y1: H - 96 } : { x0: 0, x1: W, y0: 96, y1: introTop },
    );
    retarget();
    labKey = "";
  };

  // SVG text pool
  const pool: SVGTextElement[] = [];
  let used = 0;
  let shown = 0;
  const text = (
    str: string,
    x: number,
    y: number,
    alpha: number,
    px: number,
    align: CanvasTextAlign = "left",
    col = INK,
    turn?: [number, number, number],
  ) => {
    if (alpha < 0.02 || !str) return;
    let el = pool[used];
    if (!el) {
      el = document.createElementNS("http://www.w3.org/2000/svg", "text");
      svg.appendChild(el);
      pool.push(el);
    }
    used++;
    const sig = `${str}|${px}|${align}|${col}`;
    if (el.dataset.sig !== sig) {
      el.dataset.sig = sig;
      el.textContent = str;
      el.setAttribute("font-size", String(px));
      el.setAttribute("text-anchor", align === "center" ? "middle" : align === "right" ? "end" : "start");
      el.setAttribute("fill", `rgb(${col})`);
    }
    el.setAttribute("x", x.toFixed(1));
    el.setAttribute("y", y.toFixed(1));
    el.setAttribute("opacity", Math.min(1, alpha).toFixed(2));
    if (turn) {
      el.setAttribute("transform", `rotate(${turn[0].toFixed(2)} ${turn[1].toFixed(1)} ${turn[2].toFixed(1)})`);
      el.dataset.turned = "1";
    } else if (el.dataset.turned) {
      el.removeAttribute("transform");
      delete el.dataset.turned;
    }
  };

  const widths = new Map<string, number>();
  const mw = (str: string, px: number) => {
    const key = px + "|" + str;
    let w = widths.get(key);
    if (w === undefined) {
      g.font = `400 ${px}px ${family}`;
      w = g.measureText(str).width * 1.07 + str.length * px * 0.02;
      if (widths.size < 8000) widths.set(key, w);
    }
    return w;
  };

  type Lab = {
    n: Node | null;
    ax: number;
    ay: number;
    id?: string;
    name: string;
    sub?: string;
    subHot?: boolean;
    subLocal?: boolean;
    nameHot?: boolean;
    al: number;
    hot: boolean;
    px: number;
    pr: number;
    dir: number;
    reach: number;
    lead?: boolean;
    fix?: { x: number; y: number; side: CanvasTextAlign };
  };
  type Laid = { L: Lab; ex: number; ey: number; rect: number[]; side: CanvasTextAlign; tx: number; y0: number };
  let labs: Lab[] = [];
  let occ: number[][] = [];
  let placed: { r: number[]; n: Node }[] = [];
  let laid: Laid[] = [];
  let labKey = "";
  const spot = new Map<string, number>();

  const nodeKey = (n: Node | null) =>
    !n
      ? ""
      : n.k === "leaf"
        ? "r" + n.d[0]
        : n.k === "weak"
          ? "w" + n.cls.id + n.name
          : n.k === "cls"
            ? "c" + n.id
            : n.k === "ring"
              ? "g" + n.id
              : n.k === "x"
                ? "x" + n.id
                : "p" + n.name;

  const hits = (b: number[]) => occ.some((r) => b[0] < r[2] && b[2] > r[0] && b[1] < r[3] && b[3] > r[1]);

  const place = (L: Lab): Laid | null => {
    const w = Math.max(mw(L.name, L.px), L.id ? mw(L.id, 9) : 0, L.sub ? mw(L.sub, 9.5) : 0) + 2;
    const h = (L.id ? 11 : 0) + L.px + 3 + (L.sub ? 12 : 0);
    if (L.fix) {
      const side = L.fix.side;
      const x0 = side === "left" ? L.fix.x : side === "right" ? L.fix.x - w : L.fix.x - w / 2;
      const y0 = L.fix.y - h / 2;
      const rect = [x0 - 4, y0 - 2, x0 + w + 4, y0 + h + 2];
      occ.push(rect);
      return {
        L,
        ex: L.fix.x + (side === "left" ? -7 : side === "right" ? 7 : 0),
        ey: L.fix.y,
        rect,
        side,
        tx: L.fix.x,
        y0,
      };
    }
    const key = nodeKey(L.n);
    const right = W - (panelOpen() && wide() ? PANEL + 6 : 4);
    const first = L.hot ? spot.get(key) ?? 0 : 0;
    const end = L.hot ? first + 1 : 12;
    for (let i = first; i < end; i++) {
      const len = L.reach + [0, 20, 40, 62][Math.floor(i / 3)];
      const a = L.dir + [0, 0.45, -0.45][i % 3];
      const cs = Math.cos(a);
      const sn = Math.sin(a);
      const ex = L.ax + cs * len;
      const ey = L.ay + sn * len;
      const side: CanvasTextAlign = cs > 0.3 ? "left" : cs < -0.3 ? "right" : "center";
      const x0 = side === "left" ? ex + 5 : side === "right" ? ex - 5 - w : ex - w / 2;
      const y0 = side === "center" ? (sn > 0 ? ey + 4 : ey - 4 - h) : ey - h / 2;
      const rect = [x0 - 4, y0 - 3, x0 + w + 4, y0 + h + 3];
      if (
        !L.hot &&
        (x0 < 4 ||
          x0 + w > right ||
          y0 < (wide() ? 58 : 94) ||
          y0 + h > (wide() ? H - 4 : panelOpen() ? H * 0.47 : introTop - 2) ||
          hits(rect))
      ) {
        continue;
      }
      occ.push(rect);
      spot.set(key, i);
      return {
        L,
        ex,
        ey,
        rect,
        side,
        tx: side === "left" ? x0 : side === "right" ? x0 + w : x0 + w / 2,
        y0,
      };
    }
    return null;
  };

  const drawLab = ({ L, ex, ey, rect, side, tx, y0 }: Laid) => {
    if (L.lead !== false) {
      g.strokeStyle = L.hot ? `rgb(${SIGNAL})` : `rgba(${INK},${0.26 * L.al})`;
      g.setLineDash([3, 2]);
      g.beginPath();
      g.moveTo(L.ax, L.ay);
      g.lineTo(ex, ey);
      g.stroke();
      g.setLineDash([]);
    }
    if (L.hot && !L.fix) {
      g.fillStyle = BG;
      g.fillRect(rect[0], rect[1], rect[2] - rect[0], rect[3] - rect[1]);
    }
    let y = y0;
    if (L.id) {
      text(L.id, tx, y + 8, L.al * (L.hot ? 0.92 : 0.52), 9, side, L.hot && L.fix ? SIGNAL : INK);
      y += 11;
    }
    text(L.name, tx, y + L.px - 1, L.al * (L.hot ? 1 : 0.88), L.px, side, L.nameHot ? SIGNAL : INK);
    if (L.sub) {
      text(
        L.sub,
        tx,
        y + L.px + 11,
        L.al * (L.subHot || L.subLocal || L.hot ? 0.92 : 0.52),
        9.5,
        side,
        L.subLocal ? LOCAL : L.subHot ? SIGNAL : INK,
      );
    }
  };

  const circle = (x: number, y: number, r: number) => {
    g.beginPath();
    g.arc(x, y, Math.max(0, r), 0, TAU);
  };
  const ease = (t: number) => t * t * (3 - 2 * t);
  const buffers = new Map<WNode, Float32Array>();
  const bufFor = (w: WNode) => {
    let b = buffers.get(w);
    if (!b || b.length < w.n * 2) {
      b = new Float32Array(w.n * 2);
      buffers.set(w, b);
    }
    return b;
  };
  const logos = new Map<string, HTMLImageElement>();
  const getLogo = (p: PNode) => {
    if (!p.logo) return null;
    let im = logos.get(p.name);
    if (!im) {
      im = new Image();
      im.src = p.logo;
      logos.set(p.name, im);
    }
    return im;
  };
  const nodeR = (c: CNode) => {
    const R = Math.max(4, c.r * cam.s);
    return kind === "c" ? Math.min(R, 36) : R;
  };
  const classOfNode = (n: Node | null): CNode | null =>
    !n ? null : n.k === "cls" ? n : n.k === "weak" ? n.cls : n.k === "leaf" ? n.w.cls : n.k === "x" ? n.hub : null;

  let logoNow: { p: PNode; x: number; y: number; R: number }[] = [];
  let coreNow: { n: XNode; x: number; y: number }[] = [];
  const spins = orbits.map(() => 0);

  const drawLogo = (p: PNode, x: number, y: number, R: number, al: number, hi: boolean) => {
    const im = getLogo(p);
    const ready = !!im && im.complete && im.naturalWidth > 0;
    g.globalAlpha = al;
    g.fillStyle = ready ? `rgb(${INK})` : "#232017";
    circle(x, y, R);
    g.fill();
    if (ready) {
      g.save();
      circle(x, y, Math.max(1, R - 0.5));
      g.clip();
      g.drawImage(im!, x - R, y - R, R * 2, R * 2);
      g.restore();
    }
    g.globalAlpha = 1;
    g.strokeStyle = `rgba(${hi ? SIGNAL : INK},${al * (hi ? 1 : ready ? 0.6 : 0.28)})`;
    g.lineWidth = hi ? 1.8 : 1;
    circle(x, y, R + (hi ? 2 : 0));
    g.stroke();
    g.lineWidth = 1;
    if (!ready && R >= 7) {
      text(p.name.slice(0, 1).toUpperCase(), x, y + R * 0.36, al * 0.5, Math.min(R * 0.95, 22), "center");
    }
  };

  const drawLogos = (intro: number) => {
    logoNow = [];
    const k = cam.s;
    const [ox, oy] = S(0, 0);
    const inside = mouse.x > 0 && Math.hypot(mouse.x - ox, mouse.y - oy) < G.R1 * k;
    if (!inside && !reduce && !drag) {
      orbits.forEach((o, j) => {
        spins[j] = (spins[j] + ((j % 2 ? -1 : 1) * dtNow * 5.5) / 1000 / o.r) % TAU;
      });
    }
    g.setLineDash([1, 5]);
    g.strokeStyle = `rgba(${INK},${0.11 * intro})`;
    for (const o of orbits) {
      circle(ox, oy, o.r * k);
      g.stroke();
    }
    g.setLineDash([]);
    const hw = hover?.k === "weak" ? hover : null;
    let lit: (typeof logoNow)[number] | null = null;
    for (const p of progs) {
      if (!p.strip || !p.os || !orbits[p.orbit]) continue;
      const [x, y] = P(orbits[p.orbit].r, p.oa + spins[p.orbit]);
      const R = Math.max(2.2, p.os * k);
      const o = { p, x, y, R };
      logoNow.push(o);
      if (hw === p.strip) lit = o;
      else if (x > -R && x < W + R && y > -R && y < H + R) {
        drawLogo(p, x, y, R, intro * (hw ? 0.45 : 1), false);
      }
    }
    const hole = (orbits.length ? orbits[orbits.length - 1].r - 26 : 120) * k;
    if (lit) {
      const p = lit.p;
      const [hx, hy] = P(G.R1, p.strip!.cls.a);
      const big = Math.max(lit.R + 3, 13);
      g.strokeStyle = `rgba(${SIGNAL},${0.85 * intro})`;
      g.beginPath();
      g.moveTo(lit.x, lit.y);
      g.lineTo(hx, hy);
      g.stroke();
      drawLogo(p, lit.x, lit.y, big, intro, true);
      labs.push({
        n: p.strip!,
        ax: lit.x,
        ay: lit.y,
        id: `${p.tag}  under ${p.strip!.cls.id}`,
        name: clip(p.name, 34),
        sub: [
          plural(p.count, "report"),
          p.bounty ? money(p.bounty) : "",
          p.surface ? `${num(p.surface)} subdomains` : "",
        ]
          .filter(Boolean)
          .join("   "),
        subHot: true,
        al: 1,
        hot: true,
        px: 12.5,
        pr: 5e9,
        dir: Math.atan2(lit.y - oy, lit.x - ox),
        reach: big + 9,
      });
      if (hole > 24) drawLogo(p, ox, oy, Math.min(hole * 0.66, 44), intro, true);
    } else if (hole > 24) {
      text(num(progs.length), ox, oy + 3, intro, Math.min(30, hole * 0.56), "center");
      text("programs", ox, oy + 19, intro * 0.55, 10.5, "center");
    }
  };

  const drawCore = (intro: number) => {
    coreNow = [];
    if (!model.core.length) return;
    const k = cam.s;
    const ts = now / 1000;
    const r = Math.max(1.2, 3.3 * k);
    const lit = hover?.k === "x" ? hover : null;
    g.strokeStyle = `rgba(${KEV},${0.3 * intro})`;
    g.beginPath();
    for (const [hub, b] of model.bunches) {
      const p0 = P(G.R1 - hub.r - 3, hub.a);
      const p1 = P(b.at + b.r + 2, hub.a);
      g.moveTo(p0[0], p0[1]);
      g.lineTo(p1[0], p1[1]);
    }
    g.stroke();
    g.lineWidth = Math.max(0.7, r * 0.42);
    model.core.forEach((n, i) => {
      const [x, y] = S(n.x, n.y);
      if (x < -6 || x > W + 6 || y < -6 || y > H + 6) return;
      coreNow.push({ n, x, y });
      if (n === lit) return;
      const glim = reduce ? 0.9 : 0.66 + 0.34 * Math.sin(ts * (0.5 + hash(i) * 1.3) + hash(i + 7) * TAU);
      const al = intro * glim * (lit && lit.hub !== n.hub ? 0.4 : 1);
      if (n.check) {
        g.fillStyle = `rgba(${KEV},${al})`;
        circle(x, y, r);
        g.fill();
      } else {
        g.strokeStyle = `rgba(${KEV},${al})`;
        circle(x, y, r * 0.82);
        g.stroke();
      }
    });
    g.lineWidth = 1;
    if (lit) {
      const [x, y] = S(lit.x, lit.y);
      const [hx, hy] = P(G.R1, lit.hub.a);
      g.strokeStyle = `rgba(${KEV},${0.9 * intro})`;
      g.beginPath();
      g.moveTo(x, y);
      g.lineTo(hx, hy);
      g.stroke();
      g.fillStyle = `rgb(${KEV})`;
      circle(x, y, Math.max(4, r + 2.5));
      g.fill();
      g.strokeStyle = `rgba(${KEV},0.9)`;
      circle(x, y, Math.max(4, r + 2.5) + 3.5);
      g.stroke();
      const [ox, oy] = S(0, 0);
      labs.push({
        n: lit,
        ax: x,
        ay: y,
        id: `${lit.id}   ${lit.likely}% EPSS${lit.check ? "   Nuclei check" : ""}`,
        name: clip(lit.name || lit.id, 48),
        sub: "CISA KEV · Click to inspect",
        subHot: true,
        al: 1,
        hot: true,
        px: 12.5,
        pr: 5e9,
        dir: Math.atan2(y - oy, x - ox) + Math.PI,
        reach: 14,
      });
    }
  };

  const ringOn = (f: Focus) => kind === "v" && wide() && !f.cls && !f.prog && ring.length > 0;
  const drawRing = (intro: number, f: Focus) => {
    ringNow = [];
    if (!ringOn(f)) return;
    const [ox, oy] = S(0, 0);
    const Rr = rb * cam.s + 15;
    const on = mouse.x > 0 && Math.abs(Math.hypot(mouse.x - ox, mouse.y - oy) - Rr) < 13;
    if (!on && !reduce) ringSpin = (ringSpin + (dtNow * TAU) / 300000) % TAU;
    ring.forEach((c, i) => {
      const a = -Math.PI / 2 + (i * TAU) / ring.length + ringSpin + rotNow;
      const x = ox + Math.cos(a) * Rr;
      const y = oy + Math.sin(a) * Rr;
      const hi = hover === c;
      const deg = (a * 180) / Math.PI + (Math.sin(a) > 0 ? -90 : 90);
      text(c.id, x, y + 3, intro * (hi ? 1 : 0.48), 8.5, "center", hi ? KEV : INK, [deg, x, y]);
      ringNow.push({ c, x, y });
      if (hi) {
        labs.push({
          n: c,
          ax: x,
          ay: y,
          name: clip(c.name || c.id, 48),
          sub: "CISA KEV · Click to open CVE details",
          subHot: true,
          al: 1,
          hot: true,
          px: 11.5,
          pr: 5e9,
          dir: a,
          reach: 30,
        });
      }
    });
  };

  const drawOrbit = (intro: number, f: Focus) => {
    orbitNow = [];
    if (kind !== "v" || W < 1280 || f.cls || f.prog || !orbiters.length) return;
    const [ox, oy] = S(0, 0);
    const Ro = rb * cam.s + ORBIT;
    g.strokeStyle = `rgba(${INK},${0.22 * intro})`;
    g.setLineDash([1, 5]);
    for (const mid of [0, Math.PI]) {
      g.beginPath();
      g.arc(ox, oy, Ro, mid - WIN - 0.05, mid + WIN + 0.05);
      g.stroke();
    }
    g.setLineDash([]);
    const on = mouse.x > 0 && Math.abs(Math.hypot(mouse.x - ox, mouse.y - oy) - Ro) < 34;
    if (!on && !reduce) orbit = (orbit + (dtNow * TAU) / 210000) % TAU;
    orbiters.forEach((p, i) => {
      let a = ((i * TAU) / orbiters.length + orbit) % TAU;
      if (a > Math.PI) a -= TAU;
      const d = Math.min(Math.abs(a), Math.PI - Math.abs(a));
      if (d > WIN) return;
      const x = ox + Math.cos(a) * Ro;
      const y = oy + Math.sin(a) * Ro;
      const hi = hover === p;
      drawLogo(p, x, y, hi ? 15 : 12, intro * Math.min(1, (WIN - d) / 0.1), hi);
      orbitNow.push({ p, x, y });
      if (hi) {
        labs.push({
          n: p,
          ax: x,
          ay: y - 15,
          name: clip(p.name, 28),
          nameHot: true,
          sub: `${plural(p.count, "report")} · click to mark footprint`,
          subHot: true,
          al: 1,
          hot: true,
          px: 11.5,
          pr: 4e9,
          dir: -Math.PI / 2,
          reach: 8,
        });
      }
    });
  };

  const drawDial = (intro: number, f: Focus) => {
    const k = cam.s;
    const [ox, oy] = S(0, 0);
    const st = stage();
    const hc = classOfNode(hover);
    const lead = f.cls || hc;
    const foot = f.prog;

    const shade = (c: CNode) =>
      intro *
      (f.cls
        ? c === f.cls
          ? 1
          : isChains && f.cls.shared.has(c)
            ? 0.88
            : c === hc
              ? 0.65
              : f.weak
                ? 0.08
                : 0.24
        : hc
          ? c === hc
            ? 1
            : hc.shared.has(c)
              ? 0.88
              : 0.42
          : 1);

    // Center telemetry emblems for sub-dials and Attack-Chains
    if (kind === "c" && !f.cls && f.group && G.R1 * k > 90) {
      text(f.group.id, ox, oy + 8, intro * 0.92, 44, "center");
      text(`${num(f.group.count)} CVEs`, ox, oy + 30, intro * 0.55, 11, "center");
      if (f.group.hot) text(`${num(f.group.hot)} CISA KEV`, ox, oy + 48, intro, 11.5, "center", KEV);
    }
    if (kind === "y" && !f.cls && G.R1 * k > 90) {
      text(num(model.cveTotal), ox, oy - 4, intro, 30, "center");
      text("registered CVEs", ox, oy + 16, intro * 0.55, 11, "center");
      text(`${num(model.cveHot)} CISA KEV`, ox, oy + 36, intro, 11.5, "center", KEV);
    }
    if (isProg && !f.cls && f.group && G.R1 * k > 90) {
      text(f.group.id, ox, oy + 17, intro * 0.92, 50, "center");
      text(plural(classes.length, "program"), ox, oy + 40, intro * 0.55, 11, "center");
    }
    if (isChains && !f.cls && G.R1 * k > 100) {
      text(`${num(model.chainTotalEdges)}`, ox, oy - 6, intro * 0.92, 26, "center", SIGNAL);
      text("attack-chain chords", ox, oy + 13, intro * 0.58, 10, "center");
      if (model.chainFixCount > 0) {
        text(`${num(model.chainFixCount)} fix-bypasses`, ox, oy + 30, intro * 0.9, 10, "center", LOCAL);
      }
    }

    if (kind !== "p") logoNow = [];
    if (kind !== "y") coreNow = [];

    // Guide rings + graduated reticle center crosshair
    g.lineWidth = 1;
    g.setLineDash([1, 5]);
    g.strokeStyle = `rgba(${INK},${0.14 * intro})`;
    circle(ox, oy, G.R1 * k);
    g.stroke();
    circle(ox, oy, G.R0 * k);
    g.stroke();
    g.setLineDash([]);
    g.strokeStyle = `rgba(${INK},${0.28 * intro})`;
    g.beginPath();
    g.moveTo(ox - 6, oy);
    g.lineTo(ox + 6, oy);
    g.moveTo(ox, oy - 6);
    g.lineTo(ox, oy + 6);
    g.stroke();

    // Bezel arcs
    for (const c of classes) {
      const hot = c === lead && !f.weak;
      const a0 = c.a - c.span / 2 - gap * 0.3 + rotNow;
      const a1 = c.a + c.span / 2 + gap * 0.3 + rotNow;
      g.strokeStyle = hot
        ? `rgba(${SIGNAL},${intro})`
        : isChains && c.chainFixCount
          ? `rgba(${LOCAL},${0.5 * shade(c)})`
          : `rgba(${INK},${0.42 * shade(c)})`;
      g.lineWidth = hot ? 1.8 : 1;
      g.beginPath();
      g.arc(ox, oy, c.bz * k, a0, a1);
      g.stroke();
      g.beginPath();
      for (const a of [a0, a1]) {
        g.moveTo(ox + Math.cos(a) * c.bz * k, oy + Math.sin(a) * c.bz * k);
        g.lineTo(ox + Math.cos(a) * (c.bz - 6) * k, oy + Math.sin(a) * (c.bz - 6) * k);
      }
      g.stroke();
    }
    g.lineWidth = 1;

    // Quadratic-bezier co-occurrence & attack-chain chord web
    for (const l of links) {
      const on = !!lead && (l.a === lead || l.b === lead);
      const wgt = l.n / maxLink;
      const al =
        intro *
        (foot
          ? 0.07
          : lead
            ? on
              ? 0.55 + 0.42 * wgt
              : 0.04
            : isChains
              ? 0.16 + 0.52 * wgt
              : 0.09 + 0.4 * wgt) *
        (f.weak ? 0.5 : 1);
      const a = S(l.p[0], l.p[1]);
      const c = S(l.p[2], l.p[3]);
      const b = S(l.p[4], l.p[5]);
      const col = isChains ? (on ? SIGNAL : wgt > 0.35 ? SIGNAL : INK) : on ? SIGNAL : INK;
      g.strokeStyle = `rgba(${col},${al})`;
      g.lineWidth = 1 + (on ? wgt * 2.0 : isChains ? wgt * 1.6 : !lead ? wgt * 0.8 : 0);
      g.beginPath();
      g.moveTo(a[0], a[1]);
      g.quadraticCurveTo(c[0], c[1], b[0], b[1]);
      g.stroke();
    }
    g.lineWidth = 1;

    const trace = (w: WNode) => {
      const p = w.branch;
      const a = S(p[0], p[1]);
      const c1 = S(p[2], p[3]);
      const c2 = S(p[4], p[5]);
      const b = S(p[6], p[7]);
      g.moveTo(a[0], a[1]);
      g.bezierCurveTo(c1[0], c1[1], c2[0], c2[1], b[0], b[1]);
    };

    const strip = (w: WNode, sh: number) => {
      const a = w.a + rotNow;
      const ux = Math.cos(a);
      const uy = Math.sin(a);
      const [sx, sy] = P(G.DOT0, w.a);
      const plain = w.plain;
      const pitch = G.PITCH * w.pk * k;
      const fine = pitch >= (plain ? 1.5 : 2.3);
      const dux = ux * pitch;
      const duy = uy * pitch;
      const dtx = -uy * pitch;
      const dty = ux * pitch;
      const ex = sx + dux * w.rows;
      const ey = sy + duy * w.rows;
      const m = w.cols * pitch + 40 + (w.bloom > 0 ? w.discR * 2.2 * k : 0);
      if (Math.max(sx, ex) < -m || Math.min(sx, ex) > W + m || Math.max(sy, ey) < -m || Math.min(sy, ey) > H + m) {
        return;
      }
      const on = f.weak === w;
      const hov = hover === w;
      const al = sh * (f.weak && f.cls === w.cls && !on ? 0.18 : 1) * (foot ? 0.45 : 1);
      const h0 = (w.cols - 1) / 2;
      const bl = w.bloom > 0.001 ? ease(w.bloom) : 0;
      const band = plain ? w.sev.charCodeAt(0) - 48 : -1;
      const tone = w.isFixChain ? LOCAL : band === 4 ? KEV : band === 3 ? SIGNAL : band === 2 ? AMBER : INK;
      const level = [0.28, 0.44, 0.68, 0.94, 1][band] ?? 0.72;

      if (bl > 0) {
        // Phyllotaxis sunflower bloom
        const [dcx, dcy] = P(w.discAt, w.a);
        const buf = bufFor(w);
        const root = P(G.R0 + 2, w.a);
        g.fillStyle = `rgba(17,17,14,${0.94 * bl})`;
        circle(dcx, dcy, w.discR * k + 12);
        g.fill();
        g.strokeStyle = `rgba(${INK},${0.38 * bl * al})`;
        g.beginPath();
        g.moveTo(root[0], root[1]);
        g.lineTo(dcx, dcy);
        g.stroke();
        for (let i = 0; i < w.n; i++) {
          const row = (i / w.cols) | 0;
          const lx = i - row * w.cols - h0;
          const gx = sx + dux * row + dtx * lx;
          const gy = sy + duy * row + dty * lx;
          const px = dcx + (DISC.x[i] * cosR - DISC.y[i] * sinR) * k;
          const py = dcy + (DISC.x[i] * sinR + DISC.y[i] * cosR) * k;
          buf[i * 2] = gx + (px - gx) * bl;
          buf[i * 2 + 1] = gy + (py - gy) * bl;
        }
        if (bl > 0.4) {
          g.strokeStyle = `rgba(${INK},${0.13 * ((bl - 0.4) / 0.6) * al})`;
          g.beginPath();
          for (let i = 0; i < w.n; i++) {
            g.moveTo(dcx, dcy);
            g.lineTo(buf[i * 2], buf[i * 2 + 1]);
          }
          g.stroke();
        }
        const from = Math.max(1.3, pitch * 0.46);
        const zoom = Math.min(k, 3.2);
        for (let sv = 0; sv <= 4; sv++) {
          g.fillStyle = plain
            ? `rgba(${tone},${Math.max(level, 0.72) * al})`
            : `rgba(${SEV_RGB[sv]},${SEV_ALPHA[sv] * al})`;
          for (let i = 0; i < w.n; i++) {
            const sev = Math.max(0, Math.min(4, w.sev.charCodeAt(i) - 48));
            if (sev !== sv) continue;
            const z = from + ((1.75 + sev * 0.34) * zoom - from) * bl;
            g.fillRect(buf[i * 2] - z / 2, buf[i * 2 + 1] - z / 2, z, z);
          }
        }
        for (const l of [
          hover?.k === "leaf" && hover.w === w ? hover : null,
          f.leaf && f.leaf.w === w ? f.leaf : null,
        ]) {
          if (l && l.i < w.n) {
            const z = Math.max(1.6, 2.8 * zoom) + 3;
            g.fillStyle = `rgb(${SIGNAL})`;
            g.fillRect(buf[l.i * 2] - z / 2, buf[l.i * 2 + 1] - z / 2, z, z);
          }
        }
        g.fillStyle = BG;
        g.strokeStyle = `rgba(${SIGNAL},${bl})`;
        g.lineWidth = 1.6;
        circle(dcx, dcy, 6);
        g.fill();
        g.stroke();
        g.fillStyle = `rgba(${SIGNAL},${bl})`;
        circle(dcx, dcy, 1.8);
        g.fill();
        g.lineWidth = 1;
        return;
      }
      buffers.delete(w);

      if (w.runs) {
        const half = w.cols / 2;
        const glow = hov ? 0.25 : 0;
        const LEVEL = [0.26, 0.42, 0.66, 0.94, 1];
        let i0 = 0;
        if (!fine) {
          const step = Math.max(1, Math.ceil(2.4 / pitch));
          let root = 0;
          for (const [d, n] of w.runs) {
            const r0 = Math.floor(i0 / w.cols);
            const r1 = Math.ceil((i0 + n) / w.cols);
            i0 += n;
            if (d >= 3) {
              const th = Math.max(d === 4 ? 2.6 : 1.7, (r1 - r0) * pitch);
              const o = root + th / 2 + r0 * pitch;
              root += th + 1 - (r1 - r0) * pitch;
              g.strokeStyle = `rgba(${d === 4 ? KEV : SIGNAL},${Math.min(1, LEVEL[d] + glow) * al})`;
              g.lineWidth = th;
              g.beginPath();
              g.moveTo(sx + ux * o - dtx * half, sy + uy * o - dty * half);
              g.lineTo(sx + ux * o + dtx * half, sy + uy * o + dty * half);
              g.stroke();
            } else {
              g.strokeStyle = `rgba(${d === 2 ? AMBER : INK},${Math.min(1, LEVEL[d] + 0.14 + glow) * al})`;
              g.lineWidth = 0.7;
              g.beginPath();
              for (let r = Math.ceil(r0 / step) * step; r < r1; r += step) {
                const x = sx + ux * root + dux * r - dtx * half;
                const y = sy + uy * root + duy * r - dty * half;
                g.moveTo(x, y);
                g.lineTo(x + dtx * w.cols, y + dty * w.cols);
              }
              g.stroke();
            }
          }
          g.lineWidth = 1;
        } else {
          const z0 = Math.max(1.2, pitch * 0.5);
          const reach = half * pitch + 4;
          for (const [d, n] of w.runs) {
            const cRgb = d === 4 ? KEV : d === 3 ? SIGNAL : d === 2 ? AMBER : INK;
            g.fillStyle = `rgba(${cRgb},${Math.min(1, LEVEL[d] + glow) * al})`;
            for (let row = Math.floor(i0 / w.cols), lastRow = Math.floor((i0 + n - 1) / w.cols); row <= lastRow; row++) {
              const mx = sx + dux * row;
              const my = sy + duy * row;
              if (mx < -reach || mx > W + reach || my < -reach || my > H + reach) continue;
              for (
                let col = Math.max(i0, row * w.cols) - row * w.cols,
                  endCol = Math.min(i0 + n, (row + 1) * w.cols) - row * w.cols;
                col < endCol;
                col++
              ) {
                const px = mx + dtx * (col - h0);
                const py = my + dty * (col - h0);
                if (px > -2 && px < W + 2 && py > -2 && py < H + 2) {
                  g.fillRect(px - z0 / 2, py - z0 / 2, z0, z0);
                }
              }
            }
            i0 += n;
          }
        }
      } else if (!fine) {
        const step = plain ? Math.max(1, Math.ceil(2 / pitch)) : 1;
        const strokeCol = w.isFixChain ? LOCAL : plain ? tone : isChains ? SIGNAL : INK;
        g.strokeStyle = `rgba(${strokeCol},${Math.min(1, (plain ? level : hov ? 0.96 : 0.6) + (step > 1 ? 0.12 : 0) + (hov || on ? 0.25 : 0)) * al})`;
        g.lineWidth = step > 1 ? 0.7 : Math.max(0.65, pitch * 0.5);
        g.beginPath();
        for (let i = 0; i < w.rows; i += step) {
          const cnt = i < w.rows - 1 ? w.cols : Math.max(1, w.n - w.cols * (w.rows - 1));
          const x = sx + dux * i - dtx * (w.cols / 2);
          const y = sy + duy * i - dty * (w.cols / 2);
          g.moveTo(x, y);
          g.lineTo(x + dtx * cnt, y + dty * cnt);
        }
        g.stroke();
        g.lineWidth = 1;
      } else {
        const z0 = Math.max(1.3, pitch * 0.46);
        if (plain || isChains) {
          const fillCol = w.isFixChain ? LOCAL : isChains ? SIGNAL : tone;
          g.fillStyle = `rgba(${fillCol},${Math.min(1, level + (hov || on ? 0.25 : 0)) * al})`;
          const reach = (w.cols * pitch) / 2 + 4;
          for (let row = 0; row < w.rows; row++) {
            const mx = sx + dux * row;
            const my = sy + duy * row;
            if (mx < -reach || mx > W + reach || my < -reach || my > H + reach) continue;
            const lastCol = Math.min(w.cols, w.n - row * w.cols);
            for (let col = 0; col < lastCol; col++) {
              const px = mx + dtx * (col - h0);
              const py = my + dty * (col - h0);
              if (px > -2 && px < W + 2 && py > -2 && py < H + 2) {
                g.fillRect(px - z0 / 2, py - z0 / 2, z0, z0);
              }
            }
          }
        } else {
          // Severity-lit dots: critical=crimson, high=vermilion, medium=amber, low/none=parchment-gray
          for (let sv = 0; sv <= 4; sv++) {
            const rgb = sv >= 2 ? SEV_RGB[sv] : INK;
            const baseA = sv >= 3 ? SEV_ALPHA[sv] : sv === 2 ? 0.85 : hov ? 0.82 : 0.56;
            g.fillStyle = `rgba(${rgb},${baseA * al})`;
            for (let i = 0; i < w.n; i++) {
              const sev = Math.max(0, Math.min(4, w.sev.charCodeAt(i) - 48));
              if (sev !== sv) continue;
              const row = (i / w.cols) | 0;
              const lx = i - row * w.cols - h0;
              const z = z0 * (1 + sev * 0.11);
              g.fillRect(sx + dux * row + dtx * lx - z / 2, sy + duy * row + dty * lx - z / 2, z, z);
            }
          }
        }
      }

      if (hov && !on) {
        const a0 = -0.8;
        const a1 = w.rows - 0.2;
        const b0 = -w.cols / 2 - 0.5;
        const b1 = w.cols / 2 + 0.5;
        g.strokeStyle = w.isFixChain ? `rgb(${LOCAL})` : `rgb(${SIGNAL})`;
        g.beginPath();
        g.moveTo(sx + dux * a0 + dtx * b0, sy + duy * a0 + dty * b0);
        g.lineTo(sx + dux * a1 + dtx * b0, sy + duy * a1 + dty * b0);
        g.lineTo(sx + dux * a1 + dtx * b1, sy + duy * a1 + dty * b1);
        g.lineTo(sx + dux * a0 + dtx * b1, sy + duy * a0 + dty * b1);
        g.closePath();
        g.stroke();
      }

      const mine = foot ? refs.footprint.current.get(w) : undefined;
      if (mine) {
        const z = Math.max(2.4, pitch * 0.9);
        g.fillStyle = `rgba(${SIGNAL},${intro})`;
        for (const i of mine) {
          const row = (i / w.cols) | 0;
          const lx = i - row * w.cols - h0;
          g.fillRect(sx + dux * row + dtx * lx - z / 2, sy + duy * row + dty * lx - z / 2, z, z);
        }
      }
    };

    for (const c of classes) {
      const sh = shade(c);
      g.strokeStyle = `rgba(${INK},${0.32 * sh * (foot ? 0.5 : 1)})`;
      g.beginPath();
      for (const w of c.weaks) trace(w);
      g.stroke();
      for (const w of c.weaks) strip(w, sh);
    }

    const hw = f.weak || (hover?.k === "weak" ? hover : null);
    if (hw) {
      g.strokeStyle = `rgba(${hw.isFixChain ? LOCAL : SIGNAL},${intro})`;
      g.lineWidth = 1.5;
      g.beginPath();
      trace(hw);
      g.stroke();
      g.lineWidth = 1;
    }

    // Class / hub nodes
    for (const c of classes) {
      const [x, y] = P(G.R1, c.a);
      const R = nodeR(c);
      const hot = c === lead;
      const al = shade(c);
      g.fillStyle = isIndex && R >= 7 ? `rgba(${hot ? SIGNAL : INK},${Math.max(0.25, al)})` : BG;
      g.strokeStyle = `rgba(${hot ? SIGNAL : isChains && c.chainFixCount ? LOCAL : INK},${al})`;
      g.lineWidth = hot ? 2 : 1.3;
      circle(x, y, R);
      g.fill();
      g.stroke();
      g.lineWidth = 1;
      if (!c.prog && !isIndex) {
        g.strokeStyle = `rgba(${INK},${0.5 * al})`;
        circle(x, y, R * 0.58);
        g.stroke();
      }
      if (c.prog) {
        if (R >= 3.5) drawLogo(c.prog, x, y, R * (R < 6 ? 1 : 0.8), al, hot);
      } else if (isIndex && R >= 7) {
        g.font = `500 ${Math.min(14, R * 1.05).toFixed(1)}px ${family}`;
        g.textAlign = "center";
        g.textBaseline = "middle";
        g.fillStyle = BG;
        g.fillText(c.short ?? c.id, x, y + 0.5);
      } else if (R >= (isCve ? 10 : 13)) {
        text(c.short ?? c.id, x, y + 3.5, al, Math.min(11, R * (isCve ? 0.7 : 0.6)), "center", hot ? SIGNAL : INK);
      } else {
        g.fillStyle = `rgba(${hot ? SIGNAL : INK},${al})`;
        circle(x, y, 1.7);
        g.fill();
      }
    }

    if (kind === "p") drawLogos(intro);
    if (kind === "y") drawCore(intro);

    // Animated bore-calibration vermilion signal pulses
    if (!reduce && !foot) {
      const ts = now / 1000;
      links.forEach((l, i) => {
        const on = !!lead && (l.a === lead || l.b === lead);
        if (lead && !on) return;
        const T = l.len / SPEED;
        const C = T + (on ? 0.35 : isChains ? 1.8 + 5 * hash(i) : 3 + 8 * hash(i));
        const u = (ts + hash(i + 50) * C) % C;
        const fromA = on ? l.a === lead : hash(i + 9) > 0.5;
        if (u < T) {
          const q = u / T;
          const w = quadAt(l.p, fromA ? q : 1 - q);
          const [x, y] = S(w[0], w[1]);
          g.fillStyle = `rgba(${SIGNAL},${intro * Math.min(1, Math.sin(Math.PI * q) * 5)})`;
          circle(x, y, isChains ? 2.6 : 2.2);
          g.fill();
        } else if (u < T + 0.45) {
          const to = fromA ? l.b : l.a;
          const [x, y] = P(G.R1, to.a);
          const q = (u - T) / 0.45;
          g.strokeStyle = `rgba(${SIGNAL},${intro * (1 - q) * 0.9})`;
          circle(x, y, Math.max(4, to.r * k) + 2 + q * 9);
          g.stroke();
        }
      });
      weaks.forEach((w, i) => {
        const sh = shade(w.cls);
        if (sh < 0.4 || w.bloom > 0.01) return;
        const T = w.blen / SPEED;
        const C = T + (w.cls === lead ? 0.8 + 2.6 * hash(i) : 8 + 14 * hash(i));
        const u = (ts + hash(i + 200) * C) % C;
        if (u >= T) return;
        const q = 1 - u / T;
        const p = cubicAt(w.branch, q);
        const [x, y] = S(p[0], p[1]);
        g.fillStyle = `rgba(${w.isFixChain ? LOCAL : SIGNAL},${sh * 0.9 * Math.min(1, Math.sin(Math.PI * q) * 5)})`;
        circle(x, y, 1.6);
        g.fill();
      });
      const ow = f.weak;
      const buf = ow && buffers.get(ow);
      if (ow && buf && ow.bloom > 0.9) {
        const [dcx, dcy] = P(ow.discAt, ow.a);
        for (let i = 0; i < ow.n; i += Math.max(5, Math.ceil(ow.n / 60))) {
          const q = (ts / 1.9 + hash(i)) % 1;
          g.fillStyle = `rgba(${SIGNAL},${0.9 * Math.min(1, Math.sin(Math.PI * q) * 4)})`;
          circle(dcx + (buf[i * 2] - dcx) * q, dcy + (buf[i * 2 + 1] - dcy) * q, 1.6);
          g.fill();
        }
      }
    }

    // Labels
    if (!f.cls || isChains) {
      if (!foot && !panelOpen() && wide()) {
        occ.push([20, H - 196, 360, H - 22], [W - 580, H - 144, W - 26, H - 20]);
      }
      let fp: Map<CNode, number> | null = null;
      if (foot) {
        fp = new Map();
        for (const [w, dots] of refs.footprint.current) {
          fp.set(w.cls, (fp.get(w.cls) || 0) + dots.length);
        }
      }
      for (const c of classes) {
        const [bx, by] = P(rb, c.a);
        const hot = c === hc || c === f.cls;
        const got = fp?.get(c) || 0;
        const refNode = f.cls || hc;
        const shares = !fp && !!refNode && refNode !== c && refNode.shared.has(c);
        labs.push({
          n: c,
          ax: bx,
          ay: by,
          name:
            kind === "p"
              ? clip([...c.weaks].sort((x, y) => y.count - x.count)[0]?.name || c.name, 22)
              : clip(c.name, 26),
          nameHot: hot,
          px: 12.5,
          pr: c.count,
          dir: c.a + rotNow,
          reach: ringOn(f) ? 38 : 13,
          sub: fp
            ? got
              ? `${num(got)} from ${clip(foot!.name, 20)}`
              : "none from this program"
            : shares
              ? `${num(refNode!.shared.get(c)!)} chained with ${refNode!.id}`
              : kind === "p"
                ? `${c.id}: ${plural(c.weaks.length, "program")}`
                : isChains
                  ? `${plural(c.shared.size, "partner")}${c.chainFixCount ? ` · ${num(c.chainFixCount)} fix-bypasses` : ""}`
                  : plural(c.count, noun) +
                    (c.hot ? `, ${num(c.hot)} KEV` : "") +
                    (c.prog?.surface ? `, ${num(c.prog.surface)} subdomains` : ""),
          subHot: fp ? got > 0 : shares,
          subLocal: isChains && !shares && Boolean(c.chainFixCount),
          al: shade(c) * (fp && !got ? 0.5 : 1),
          hot,
        });
      }
    } else {
      const c = f.cls;
      const [nx, ny] = P(G.R1, c.a);
      const nr = nodeR(c);
      if (!f.weak || f.weak.flat) {
        if (wide()) {
          labs.push({
            n: null,
            ax: nx,
            ay: ny,
            id: c.tag,
            name: c.name,
            sub: plural(c.count, noun) + (c.bounty ? `  ${money(c.bounty)}` : ""),
            subHot: true,
            al: intro,
            hot: false,
            px: 13,
            pr: 3e9,
            dir: 0,
            reach: 0,
            lead: false,
            fix: { x: nx, y: ny + nr + 28, side: "center" },
          });
        }
        const tips = c.weaks.map((w) => ({ w, p: P(w.tip + 5, w.a) }));
        const entry = (w: WNode) =>
          `${w.tag}  ${plural(w.count, w.unit || noun)}${w.bounty ? "  " + money(w.bounty) : ""}`;
        if (wide()) {
          const per = Math.max(4, Math.floor((st.y1 - st.y0 - 30) / ROW));
          const colX = Math.min(P(c.bz, c.a)[0], ...tips.map((q) => q.p[0])) - 16;
          const rows = [...tips]
            .sort((a, b) => b.w.count - a.w.count)
            .slice(0, per)
            .sort((a, b) => a.p[1] - b.p[1]);
          const ys = rows.map((q) => q.p[1]);
          const blocks: { at: number; n: number; top: number }[] = [];
          ys.forEach((y, i) => {
            blocks.push({ at: i, n: 1, top: y });
            while (blocks.length > 1) {
              const b = blocks[blocks.length - 1];
              const a = blocks[blocks.length - 2];
              if (a.top + a.n * ROW <= b.top) break;
              blocks.pop();
              a.n += b.n;
              let ssum = 0;
              for (let j = 0; j < a.n; j++) ssum += ys[a.at + j] - j * ROW;
              a.top = ssum / a.n;
            }
          });
          for (const b of blocks) for (let j = 0; j < b.n; j++) ys[b.at + j] = b.top + j * ROW;
          const shift = ys.length
            ? Math.max(0, st.y0 + 22 - ys[0]) - Math.max(0, ys[ys.length - 1] - (st.y1 - 16))
            : 0;
          rows.forEach(({ w, p }, i) =>
            labs.push({
              n: w,
              ax: p[0],
              ay: p[1],
              id: entry(w),
              name: clip(w.name, 38),
              al: intro,
              hot: hover === w || f.weak === w,
              px: 11.5,
              pr: 2e9 - i,
              dir: 0,
              reach: 0,
              fix: { x: colX, y: ys[i] + shift, side: "right" },
            }),
          );
        }
      } else {
        const w = f.weak;
        const [dcx, dcy] = P(w.discAt, w.a);
        const R = w.discR * k;
        const buf = buffers.get(w);
        const host = isProg && w.plain;
        if (wide()) {
          labs.push({
            n: null,
            ax: dcx,
            ay: dcy,
            id: w.tag,
            name: clip(w.name, 48),
            sub: plural(w.count, w.unit || noun) + (w.bounty ? `  ${money(w.bounty)}` : ""),
            subHot: true,
            al: intro,
            hot: false,
            px: 13,
            pr: 3e9,
            dir: 0,
            reach: 0,
            lead: false,
            fix: { x: dcx, y: dcy - R - 36, side: "center" },
          });
        }
        if (buf && w.bloom > 0.85 && w.loaded && wide()) {
          const per = namesPerPage(H);
          const from = Math.min(refs.colPage.current * per, Math.max(0, w.leaves.length - 1));
          const top = w.leaves
            .slice(from, from + per)
            .filter((l) => l.i < w.n)
            .map((l) => ({ l, x: buf[l.i * 2], y: buf[l.i * 2 + 1] }))
            .sort((a, b) => a.x - b.x);
          const half = Math.ceil(top.length / 2);
          [top.slice(0, half), top.slice(half)].forEach((col, si) => {
            col.sort((a, b) => a.y - b.y);
            const y0 = dcy - ((col.length - 1) * ROW) / 2;
            col.forEach(({ l, x, y }, i) =>
              labs.push({
                n: l,
                ax: x,
                ay: y,
                id: host
                  ? ""
                  : isCve
                    ? l.d[1]
                      ? `${l.d[0]}  ${l.d[4]}% EPSS`
                      : `${l.d[4]}% EPSS`
                    : [`#${l.d[0]}`, isProg ? "" : l.d[5], money(l.d[3])].filter(Boolean).join("  "),
                name: clip(
                  host ? String(l.d[0]) : l.d[1] || (isCve ? String(l.d[0]) : "Summary pending"),
                  42,
                ),
                al: 1,
                hot: hover === l || f.leaf === l,
                px: 11,
                pr: 1e8 - i,
                dir: 0,
                reach: 0,
                fix: { x: si ? dcx + R + 44 : dcx - R - 44, y: y0 + i * ROW, side: si ? "left" : "right" },
              }),
            );
          });
        }
        const hl =
          hover?.k === "leaf" && hover.w === w ? hover : f.leaf && f.leaf.w === w ? f.leaf : null;
        if (hl && buf && hl.i < w.n && !labs.some((q) => q.n === hl)) {
          const d = hl.d;
          const x = buf[hl.i * 2];
          const y = buf[hl.i * 2 + 1];
          labs.push({
            n: hl,
            ax: x,
            ay: y,
            id: host ? "" : isCve ? String(d[0]) : `#${d[0]}`,
            name: clip(
              host ? String(d[0]) : d[1] || (isCve ? String(d[0]) : "Details pending"),
              64,
            ),
            sub: host
              ? ""
              : isCve
                ? `${d[4]}% likelihood of exploitation`
                : [d[5], d[2] ? SEVERITIES[d[2]] : "", money(d[3]), d[4] ? `${d[4]} votes` : ""]
                    .filter(Boolean)
                    .join("   "),
            subHot: true,
            al: 1,
            hot: true,
            px: 11.5,
            pr: 0,
            dir: Math.atan2(y - dcy, x - dcx),
            reach: 13,
          });
        }
      }
    }

    drawOrbit(intro, f);
    drawRing(intro, f);

    if (hover?.k === "weak" && hover !== f.weak && !labs.some((q) => q.n === hover)) {
      const w = hover;
      const p = P(w.tip + 5, w.a);
      labs.push({
        n: w,
        ax: p[0],
        ay: p[1],
        id: `${w.tag}  ${plural(w.count, w.unit || noun)}`,
        name: clip(w.name, 44),
        al: 1,
        hot: true,
        px: 11.5,
        pr: 0,
        dir: w.a + rotNow,
        reach: 14,
      });
    }
  };

  const pick = (mx: number, my: number): Node | null => {
    setDial();
    for (const q of placed) if (mx > q.r[0] && mx < q.r[2] && my > q.r[1] && my < q.r[3]) return q.n;
    for (const o of logoNow) {
      if (Math.hypot(o.x - mx, o.y - my) < Math.max(7, o.R + 2)) return o.p.strip!;
    }
    if (coreNow.length) {
      let best: XNode | null = null;
      let bd = Math.max(5, 3.3 * cam.s + 3);
      for (const o of coreNow) {
        const d = Math.hypot(o.x - mx, o.y - my);
        if (d < bd) {
          bd = d;
          best = o.n;
        }
      }
      if (best) return best;
    }
    for (const o of orbitNow) if (Math.hypot(o.x - mx, o.y - my) < 16) return o.p;
    for (const o of ringNow) if (Math.hypot(o.x - mx, o.y - my) < 20) return o.c;

    const f = refs.focus.current;
    const k = cam.s;
    const ow = f.weak;
    const buf = ow && buffers.get(ow);
    if (ow && buf && ow.bloom > 0.5) {
      const [dcx, dcy] = P(ow.discAt, ow.a);
      if (Math.hypot(mx - dcx, my - dcy) < ow.discR * k + 10) {
        let bi = -1;
        let bd = Math.max(7, 2.6 * k);
        for (let i = 0; i < ow.n; i++) {
          const d = Math.hypot(buf[i * 2] - mx, buf[i * 2 + 1] - my);
          if (d < bd) {
            bd = d;
            bi = i;
          }
        }
        return bi >= 0 && ow.leaves[bi] ? ow.leaves[bi] : ow;
      }
    }
    for (const c of classes) {
      const [x, y] = P(G.R1, c.a);
      if (Math.hypot(x - mx, y - my) < Math.max(12, c.r * k + 4)) return c;
    }
    const [wx, wy] = unS(mx, my);
    const r = Math.hypot(wx, wy);
    const a = Math.atan2(wy, wx);
    if (r < G.R1 - 26 || r > rb + 8) return null;
    const c = classes.find((x) => Math.abs(angDiff(a, x.a)) <= x.span / 2 + gap);
    if (!c) return null;
    if ((f.cls === c || (!f.cls && k > s0 * 1.7)) && r > G.R0 - 8) {
      let best: WNode | null = null;
      let bd = 1e9;
      for (const w of c.weaks) {
        const d = angDiff(a, w.a);
        const along = r * Math.cos(d);
        const lat = Math.abs(r * Math.sin(d));
        const half = (w.cols * G.PITCH * w.pk) / 2 + Math.max(1.2, 5 / k);
        if (along >= G.R0 - 6 && along <= w.tip + 6 && lat <= half && lat / half < bd) {
          bd = lat / half;
          best = w;
        }
      }
      if (best) return best;
    }
    return c;
  };

  const finish = () => {
    // Live instrument crosshair + optical reticle coordinates
    if (mouse.x > 0 && !drag) {
      g.fillStyle = `rgba(${INK},0.07)`;
      g.fillRect(mouse.x, 0, 1, H);
      g.fillRect(0, mouse.y, W, 1);
      g.strokeStyle = `rgba(${SIGNAL},0.42)`;
      g.beginPath();
      g.moveTo(mouse.x - 5, mouse.y);
      g.lineTo(mouse.x + 5, mouse.y);
      g.moveTo(mouse.x, mouse.y - 5);
      g.lineTo(mouse.x, mouse.y + 5);
      g.stroke();
      const [wx, wy] = unS(mouse.x, mouse.y);
      const pad = (v: number) => (v < 0 ? "-" : "") + String(Math.abs(Math.round(v))).padStart(4, "0");
      if (!hover) {
        text(
          `x ${pad(wx)} y ${pad(wy)}`,
          Math.min(mouse.x + 8, W - 98),
          Math.min(mouse.y + 14, H - 8),
          0.38,
          10,
        );
      }
      hooks.onCoords?.(Math.round(wx), Math.round(wy), true);
    }
    for (let i = used; i < shown; i++) pool[i].setAttribute("opacity", "0");
    shown = used;
  };

  const frame = (t: number) => {
    if (!born) born = t;
    now = t;
    setDial();
    const dt = Math.min(64, t - last);
    last = t;
    const e = reduce ? 1 : 1 - Math.exp(-dt / 190);
    const lens = refs.lens.current;
    const f = refs.focus.current;

    if (lastDial !== classes) {
      const first = lastDial === null;
      lastDial = classes;
      retarget();
      hover = null;
      labKey = "";
      if (!first) {
        Object.assign(cam, tgt);
        born = t;
      }
    }
    if (lastFocus !== f || lastDrawer !== refs.drawerOpen.current) {
      lastFocus = f;
      lastDrawer = refs.drawerOpen.current;
      retarget();
    }

    cam.x += (tgt.x - cam.x) * e;
    cam.y += (tgt.y - cam.y) * e;
    cam.s += (tgt.s - cam.s) * e;
    cam.rot += (tgt.rot - cam.rot) * e;
    cam.ax += (tgt.ax - cam.ax) * e;
    cam.ay += (tgt.ay - cam.ay) * e;

    for (const c of classes) {
      const to = f.cls === c && !isChains ? c.tip + 16 : rb;
      c.bz += (to - c.bz) * e;
    }
    for (const w of weaks) {
      const to = f.weak === w && !w.flat && !isChains ? 1 : 0;
      if (w.bloom !== to) {
        w.bloom += (to - w.bloom) * (reduce ? 1 : 1 - Math.exp(-dt / 230));
        if (Math.abs(to - w.bloom) < 0.002) w.bloom = to;
      }
    }

    const intro = reduce ? 1 : ss(0, 1200, t - born);
    dtNow = dt;
    rotNow = cam.rot - (1 - ease(intro)) * 0.42;
    cosR = Math.cos(rotNow);
    sinR = Math.sin(rotNow);

    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, W, H);
    used = 0;
    labs = [];
    occ = [];

    drawDial(intro, f);

    const key = `${cam.x.toFixed(2)}|${cam.y.toFixed(2)}|${cam.s.toFixed(4)}|${rotNow.toFixed(4)}|${cam.ax.toFixed(1)}|${cam.ay.toFixed(1)}|${W}x${H}|${labs.length}|${nodeKey(hover)}|${nodeKey(f.leaf || f.weak || f.cls || f.prog)}|${intro.toFixed(2)}|${refs.colPage.current}|${refs.dataVer.current}|${f.weak ? f.weak.bloom.toFixed(3) : ""}|${lens}|${f.group?.id || ""}|${refs.drawerOpen.current ? 1 : 0}`;
    if (key !== labKey) {
      labKey = key;
      laid = [];
      const fixed = occ.length;
      labs.sort((a, b) => Number(b.hot) - Number(a.hot) || b.pr - a.pr);
      for (let i = 0; i < labs.length && i < 420; i++) {
        const q = place(labs[i]);
        if (q) laid.push(q);
      }
      placed = laid.filter((q) => q.L.n).map((q) => ({ r: q.rect, n: q.L.n! }));
      occ.length = fixed;
    }
    for (const q of laid) drawLab(q);

    finish();
    raf = requestAnimationFrame(frame);
  };

  const down = (e: PointerEvent) => {
    drag = { x: e.clientX, y: e.clientY, cx: cam.x, cy: cam.y };
    moved = false;
    cv.setPointerCapture(e.pointerId);
  };
  const move = (e: PointerEvent) => {
    mouse = { x: e.clientX, y: e.clientY };
    if (drag) {
      const dx = e.clientX - drag.x;
      const dy = e.clientY - drag.y;
      if (Math.hypot(dx, dy) > 4) moved = true;
      if (moved) {
        tgt.x = cam.x = drag.cx - dx / cam.s;
        tgt.y = cam.y = drag.cy - dy / cam.s;
        cv.style.cursor = "grabbing";
      }
    } else {
      hover = pick(e.clientX, e.clientY);
      cv.style.cursor = hover ? "pointer" : "grab";
    }
  };
  const up = (e: PointerEvent) => {
    if (drag && !moved) {
      const n = pick(e.clientX, e.clientY);
      const f = refs.focus.current;
      if (n?.k === "ring") hooks.open(`/cve/${n.id}`);
      else if (n && !(n.k === "weak" && f.weak === n && !f.leaf)) hooks.setFocus(n);
      else if (!n && (f.cls || f.prog || f.group)) hooks.stepOut();
    }
    drag = null;
    cv.style.cursor = "grab";
  };
  const wheel = (e: WheelEvent) => {
    e.preventDefault();
    const ns = Math.max(tgt.s * 0.2, Math.min(9, tgt.s * Math.exp(-e.deltaY * 0.0016)));
    const px = (e.clientX - cam.ax) / cam.s + cam.x;
    const py = (e.clientY - cam.ay) / cam.s + cam.y;
    tgt.x = px - (e.clientX - tgt.ax) / ns;
    tgt.y = py - (e.clientY - tgt.ay) / ns;
    tgt.s = ns;
  };
  const leave = () => {
    mouse = { x: -1, y: -1 };
    hover = null;
    hooks.onCoords?.(0, 0, false);
  };

  size();
  Object.assign(cam, tgt, { s: reduce ? tgt.s : tgt.s * 0.9 });
  window.addEventListener("resize", size);
  cv.addEventListener("pointerdown", down);
  cv.addEventListener("pointermove", move);
  cv.addEventListener("pointerup", up);
  cv.addEventListener("pointerleave", leave);
  cv.addEventListener("wheel", wheel, { passive: false });
  raf = requestAnimationFrame(frame);

  return () => {
    cancelAnimationFrame(raf);
    window.removeEventListener("resize", size);
    cv.removeEventListener("pointerdown", down);
    cv.removeEventListener("pointermove", move);
    cv.removeEventListener("pointerup", up);
    cv.removeEventListener("pointerleave", leave);
    cv.removeEventListener("wheel", wheel);
    pool.forEach((el) => el.remove());
  };
}
