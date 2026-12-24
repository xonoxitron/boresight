# Boresight: Brand & Visual Identity Specification

> **Status**: Canonical brand specification (`v0.4.0`, replaces placeholder `cyber-asmie`).
> **Product**: **Boresight**
> **CLI / Package**: `boresight`
> **Tagline**: *"Every disclosed bug, zeroed to bare metal."*

---

## 1. Selected Product Identity

| Attribute | Value |
|---|---|
| **Product Name** | **Boresight** |
| **Display Logotype** | `B O R E S I G H T` (uppercase, tracked `0.28em`–`0.32em`) |
| **CLI Binary** | `boresight` (`boresight init`, `boresight models`, `boresight serve`, `boresight hunt`, `boresight enrich`, `boresight search`, `boresight ask`, `boresight triage`, `boresight mcp-stdio`, `boresight pack`, `boresight doctor`) |
| **Python Package** | `boresight` (`backend/boresight/`) |
| **Environment Variable Prefix** | `BORESIGHT_` (e.g., `BORESIGHT_DB`, `BORESIGHT_MODEL`, `BORESIGHT_OFFLINE`) |
| **Canonical Database** | `data/boresight.db` (SQLite WAL + FTS5 + Int8/FP32 vectors + HMAC receipts) |
| **MCP Server ID** | `boresight` (tool prefix `boresight_*`, with drop-in `hexbrain_*` aliases) |
| **Primary Tagline** | **Every disclosed bug, zeroed to bare metal.** |
| **Technical Subtitle** | *100% local offensive-security intelligence engine and radial vulnerability atlas, powered natively by ASMIE.* |

### Why Boresight?

1. **Literal Engineering Meaning**: *Boresighting* is the mechanical and optical calibration process that aligns a precision sight's reticle directly to the physical centerline of a bore, radar dish, or sensor axis: eliminating parallax, zeroing out drift, and locking every sighting directly to physical reality.
2. **Bare-Metal Resonance**: Directly expresses what differentiates this platform from cloud-dependent security copilots. Reasoning runs natively on local silicon through ASMIE v0.4.0 (ISO C99 + hand-tuned AVX2/NEON/RVV assembly) with zero cloud APIs, zero OAuth, and zero telemetry drift.
3. **Offensive-Security Gravitas**: Carries the seriousness of Tier-1 research instruments (comparable in tone to *Nuclei*, *Censys*, *Caido*, *Ghidra*, *Sliver*) without cliché `"cyber-"`, `"hex-"`, `"-gpt"`, `"-ai"`, or toy/hacker-movie aesthetics.
4. **Visual Alignment**: Pairs naturally with the rotating radial-dial atlas, graduated tick bezel, live coordinate crosshair (`x 0000 y 0000`), and corner fiducial registration marks.

---

## 2. Collision Audit & Vetting Results

All candidate names were vetted via live web search across cybersecurity tooling, offensive frameworks, CVE/threat-intelligence platforms, MCP/AI developer ecosystems, GitHub, and PyPI.

### Selected Winner & Runner-Ups

| Rank | Candidate | CLI | Meaning / Metaphor | Web / PyPI / Security Collision Check | Verdict |
|---|---|---|---|---|---|
| **1 (Selected)** | **Boresight** | `boresight` | Optical-to-bore centerline calibration; zero drift, zero parallax | **Clear.** Zero cybersecurity, offensive-security, bug-bounty, threat-intel, LLM/MCP, or PyPI collisions. Only unrelated physical aerospace/drone hardware (*Boresight Ltd* UAV targets) and a small spacecraft attitude script (`tanagraspace/boresight`). | **Selected** |
| **2 (Runner-Up #1)** | **Graticule** | `graticule` | Graduated reticle/coordinate scale etched onto optical sight glass | **Clear in security.** No standalone cybersecurity tool or PyPI security package. Minor noise from GIS/R mapping packages (`hypertidy/graticule`, Ruby gem) and an unrelated FFmpeg waveform filter advisory (`CVE-2026-151036`, `graticule_row()`). | **Runner-Up #1**: refined cartographic gravitas, slightly more passive than *Boresight* and overlaps with GIS terminology. |
| **3 (Runner-Up #2)** | **Stator** | `stator` | Stationary bare-metal core surrounding a rotating rotor/dial | **Clear in security.** Zero cybersecurity or PyPI collisions; only an unrelated bioinformatics pipeline (`STATOR`). | **Runner-Up #2**: crisp 6-letter bare-metal identity, slightly less evocative of offensive sighting/cartography. |

### Eliminated Candidates (Collisions Found)

| Candidate | Collision Reason |
|---|---|
| `Alidade` | Active collision with `alidade-ai` (MCP code intelligence) and `blakeridgway/alidade` (Kubernetes operator). |
| `Coldbore` | Active collision with `ColdBore-RD` (local-first agent orchestration + `signal-atlas`) and Coldbore Consulting Group (AI security). |
| `Reticle` | Active collision with `reticlehq/reticle` (AI agent MCP verification) and `soth-ai/mcp-reticle` (MCP JSON-RPC proxy). |
| `Gnomon` | Active collision with *Gnomon* STRIDE threat-modeling CLI (`gnomonapp.com`) and DARPA *Gnomon* threat-intel program. |
| `Vernier` | Taken on PyPI (`vernier` Rust COCO evaluator) and major instrumentation brand (Vernier Science Education). |
| `Stria` | Taken on PyPI (`stria` SQLite knowledge DB) and phonetically too close to *Strix* (`usestrix/strix`, autonomous AI pentest agent). |
| `Lodestone` | Taken on PyPI (`lodestone` bot framework) and multiple LLM routing utilities. |
| `Sonde` | Generic French/German term for network IDS sensors; PyPI telemetry packages (`sondehub`). |

---

## 3. Visual Identity Guidelines

Boresight honors the **warm dark-charcoal technical instrument** language pioneered by HexBrainAI (dark mineral slate, warm parchment ink, hot vermilion signals, rotating radial dial, corner registration marks, coordinate crosshair) while forging an unmistakable identity rooted in **optical calibration** and **verifiable bare-metal local compute**.

### 3.1 Color Palette (Dark Obsidian Primary & Light Archival Vellum `v0.5.0` WCAG 2.1 AA)

All colors are defined as CSS custom properties in `frontend/src/styles/tokens.css`, defaulting to **Dark Obsidian (`#11110E`)** with a full **`data-theme="light"` Archival Vellum (`#F6F4ED`)** optical theme toggleable via `[T]` or the header button (persisted in `localStorage` and mirrored across all 5 Canvas/SVG lenses via `deck/palette.ts`).

| Token | Dark Obsidian (`default`) | Light Archival Vellum (`data-theme="light"`) | Role |
|---|---|---|---|
| `--bg` | `#11110e` | `#f6f4ed` | Primary canvas: machined anodized dark charcoal / archival vellum |
| `--panel` | `#171612` | `#ffffff` | Analyst workbench drawer, side inspector, code blocks |
| `--raise` | `#201e18` | `#ece8dc` | Elevated controls, segmented nav pills, input wells |
| `--line` | `#322f25` | `#d8d3c5` | Hairline borders, bezel rings, tick marks, dividers |
| `--line-hi` | `#4d4839` | `#b8b2a2` | Active ticks, focused borders, subtle radial arcs |
| `--ink` | `#efe6d0` | `#151411` | Primary typography: warm phosphor parchment / deep charcoal ink |
| `--dim` | `#918a77` | `#5c574b` | Secondary labels, timestamps, muted metadata |
| `--signal` | `#ff622e` | `#d94616` | Primary accent: bore-calibration vermilion (active focus, bezier attack-chain pulses, Optical Starburst vectors, focus rings, selection) |
| `--kev` | `#ff3b30` | `#c92a22` | Critical / Exploited-in-the-wild crimson (CISA KEV markers, critical severity pips, high duplicate-risk alert) |
| `--amber` | `#e6a83a` | `#b87b14` | Medium/elevated warning (EPSS >= 10%, informative/N/A risk caution, medium severity) |
| `--local` | `#5ec98b` | `#1b7a4a` | **Boresight signature state**: 100% local/offline lock, verified `HMAC-SHA256` tool receipts, active ASMIE SIMD backend badge |

#### Severity & Risk Dot Scale (Canvas & UI)

| Index | Severity / CVE Band | Hex | Opacity / Style |
|---|---|---|---|
| `0` | None / Unlikely (`EPSS < 1%`) | `#696354` | `0.45` muted dot |
| `1` | Low / Possible (`1%–10%`) | `#918a77` | `0.72` warm gray |
| `2` | Medium / Likely (`>= 10%`) | `#e6a83a` | `0.88` instrument amber |
| `3` | High / Ready Check (Nuclei) | `#ff622e` | `0.95` signal vermilion |
| `4` | Critical / Exploited (CISA KEV) | `#ff3b30` | `1.00` KEV crimson (filled = Nuclei check, hollow ring = manual verify) |

### 3.2 Typography (100% Local · Zero Remote Font Requests)

Boresight NEVER loads fonts from Google Fonts or any external CDN. All font files are vendored locally in `frontend/public/fonts/` and declared via local `@font-face` rules:

1. **Primary Instrument Face**: Self-hosted **Recursive** variable WOFF2 (SIL OFL), enabling seamless `font-variation-settings: "MONO" 0` (editorial sans for report write-ups and analyst prose), `"MONO" 0.5` (semi-mono for Command Deck SVG labels, HUD readouts, buttons, and footer), and `"MONO" 1` (strict monospace for HTTP requests, payloads, CVEs, and HMAC receipts).
2. **Fallback Stack**:
   - Prose: `"Recursive", ui-sans-serif, system-ui, -apple-system, sans-serif`
   - Technical / Code: `"Recursive", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace`
3. **Numeric Discipline**: `font-variant-numeric: tabular-nums` is mandatory on all live counters, bounties, coordinates (`x 0412 y 0891`), percentages, EPSS scores, latency (`ms`), and ASMIE throughput (`tok/s`).

### 3.3 Geometric Brand Mark (`BoresightMark`)

A crisp 1px-stroke vector reticle (viewBox `0 0 32 32`, crisp at 20px–64px):

- Outer graduated calibration ring (`r=13`, `--line-hi` stroke) with 4 cardinal bore ticks protruding inward (`0°`, `90°`, `180°`, `270°`, `--ink` stroke).
- Inner optical aperture ring (`r=6.5`, `--ink` stroke, interrupted at cardinal axes to create a floating crosshair gap).
- Central zeroed alignment pip (`r=1.8`, solid `--signal` `#ff622e` fill).

```svg
<svg viewBox="0 0 32 32" width="24" height="24" fill="none" aria-hidden="true">
  <circle cx="16" cy="16" r="13" stroke="currentColor" stroke-opacity="0.35" stroke-width="1"/>
  <circle cx="16" cy="16" r="6.5" stroke="currentColor" stroke-width="1.25" stroke-dasharray="6.2 4.01" stroke-dashoffset="3.1"/>
  <path d="M16 1.5V6.5M16 25.5V30.5M1.5 16H6.5M25.5 16H30.5" stroke="currentColor" stroke-width="1.25"/>
  <circle cx="16" cy="16" r="2" fill="#ff622e"/>
</svg>
```

### 3.4 Instrument Chrome & Spatial Signature

1. **Corner Fiducials**: Four fixed 9×9px `+` registration crosshairs pinned `12px` from each viewport corner (`opacity: 0.48`).
2. **Ambient Calibration Dial**: Top-right clipped 860×860px SVG tick-dial behind content pages, rotating slowly (`240s` linear; disabled under `prefers-reduced-motion: reduce`).
3. **Live Coordinate & Bare-Metal Telemetry Strip**:
   - Bottom-left subtle mono readout: `x 0000 y 0000` cursor coordinates (on desktop atlas) alongside a live local-attestation pill: `● LOCAL · ASMIE v0.4.0 · AVX2-FMA · 0 CLOUD` (emerald `--local` indicator).
4. **Cryptographic Receipt Chips**: Every local agent tool invocation and triage response displays a compact expandable receipt pill (`HMAC ✓ 8f3a…c912 · 14ms`) proving deterministic execution against the local SQLite corpus.
5. **5-Lens Precision Optical Command Deck, `/enrich`, `/workspace` & Mandatory `axe-core` WCAG 2.1 AA UX (`v0.5.0`)**:
   - **Lens 1 (`Semantic Map`)**: High-DPI `<canvas>` 2D PCA projection of `18,972` vectors (`15,316` H1 + `1,793` lateral + `1,863` KEV) with smooth `tanh` normalization, collision-resolved cluster beacons, live vermilion/emerald **Optical Starburst** neighbor inspection on click, and bidirectional URL deep-linking (`/?lens=semantic&report=341876`).
   - **Lens 2 (`Optical Polar`)**: Original 72-tick concentric optical reticle echoing `BoresightMark` with 18 class arcs, proportional outer weakness ring, and 360-degree drill-down focus.
   - **Lens 3 (`Attack Chains`)**, **Lens 4 (`Programs` Squarified Treemap)**, and **Lens 5 (`CVE Risk` Year × log-EPSS Matrix)**.
   - **Interactive Scanner Enricher (`/enrich`)**: Drag-and-drop / paste Nuclei, Burp, SARIF, Nmap, or SBOM payloads with P0-KEV..P3-INFO KPI strip, sortable findings table, Nuclei CLI + H1 precedents + ATT&CK/OWASP/SigmaHQ drawer, and 1-click `.md`/`.json`/`.sarif` export.
   - Collapsible **360px Live Intelligence Rail** + slide-over **Local Analyst Drawer** (`440px` right dock) + machined **Keyboard Shortcuts** modal (`?`) + **Dark Obsidian / Light Archival Vellum** toggle (`T`).

### 3.5 Editorial Voice & Copywriting Rules

- **Direct and Empirical**: Write like a senior vulnerability researcher documenting a reproduction. Prefer *"183 reports (4.2× baseline lift)"* over *"AI-powered insights"*.
- **Zero Hype**: Never use buzzwords (*revolutionary, next-gen, AI magic, autonomous hacker*). Describe exact mechanics (*BM25 + Int8 RRF retrieval*, *RFC 8259 JSON-constrained decode*, *HMAC-SHA256 tool receipt*).
- **Explicit Scope & Grounding**: Every attack-surface list reminds researchers that host discovery is not authorization; every CVE match reminds researchers to verify with its check before reporting; every report citation links directly to its `#ID`.
