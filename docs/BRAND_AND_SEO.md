# Boresight: Brand Identity, Visual System & GitHub SEO/SEM Guide

This guide codifies the visual identity, dark/light color system, `assets/` inventory, GitHub metadata (`gh repo edit`), cross-repo `xonoxitron` positioning, and launch copy for **Boresight** (`v0.6.0`, `https://github.com/xonoxitron/boresight`). For the original brand collision audit and UI token derivations, see [`docs/BRANDING.md`](BRANDING.md).

---

## 1. Brand Positioning & Voice

- **Product Name**: **Boresight** (`B O R E S I G H T`)
- **Primary Tagline**: *Every disclosed bug, zeroed to bare metal.*
- **Category Statement**: A **100% local, zero-cloud offensive-security intelligence engine and 5-lens optical command deck**, powered natively by **ASMIE `v0.4.0`** (ISO C99 + hand-tuned AVX2/NEON/RVV assembly) over `15,316` HackerOne reports, `11` lateral infosec feeds (`10,088` entries), `6,354` CVEs, `74,840` symmetric Int8 vectors (`ARAG v1`), and a `61,572`-record 5-track zero-drift/zero-leak ML trainset.
- **Sibling Lineage with `asmie`**: Shares Matteo Pisani's (`xonoxitron`) Swiss precision-instrument discipline and warm vermilion register accent (`#FF622E` sibling to `asmie`'s `#FF541F`), while introducing Boresight's own optical reticle (`BoresightMark`), machined mineral obsidian dark ground (`#11110E`), and emerald offline attestation accent (`#5EC98B`).
- **Editorial Voice**:
  - **Empirical & Senior-Researcher Direct**: Lead with counts, byte alignments, latencies (`ms`), throughput (`tok/s`), and cryptographic verification (`HMAC-SHA256`, `532/532` SHA-256). Zero AI hype or vaporware.
  - **Authorized & Scoped**: Always distinguish discovery from authorization; treat retrieved write-ups as untrusted content.
  - **Punctuation Standard**: Use crisp technical punctuation (`·`, `:`, `→`, `×`) and avoid em-dashes or en-dashes across docs and metadata.

---

## 2. Visual Asset Inventory (`assets/`)

Every vector SVG is XML-validated (`viewBox`, explicit `width`/`height`, zero remote font URLs) and every PNG is lossless, crisp, and dimension-verified by `scripts/check_repo.py`:

| Asset File | Dimensions | Format | Primary Usage |
| :--- | :---: | :---: | :--- |
| [`assets/boresight-logo.svg`](../assets/boresight-logo.svg) | `512 × 512` | Vector SVG | Swiss optical reticle emblem (`BoresightMark`), azimuthal bezel, vermilion zero-point pip |
| [`assets/boresight-icon.png`](../assets/boresight-icon.png) | `512 × 512` | Lossless PNG | Repository avatar, package/app icon, Discord/Slack emblem |
| [`assets/boresight-banner-dark.svg`](../assets/boresight-banner-dark.svg) | `1280 × 320` | Vector SVG | GitHub README `<picture>` hero banner (`prefers-color-scheme: dark`, 3-zone telemetry layout) |
| [`assets/boresight-banner-light.svg`](../assets/boresight-banner-light.svg) | `1280 × 320` | Vector SVG | GitHub README `<picture>` hero banner (`prefers-color-scheme: light`, archival vellum) |
| [`assets/boresight-arch-dark.svg`](../assets/boresight-arch-dark.svg) | `1280 × 580` | Vector SVG | GitHub README `<picture>` architecture schematic (`dark`) |
| [`assets/boresight-arch-light.svg`](../assets/boresight-arch-light.svg) | `1280 × 580` | Vector SVG | GitHub README `<picture>` architecture schematic (`light`) |
| [`assets/boresight-social-preview.svg`](../assets/boresight-social-preview.svg) | `1280 × 640` | Vector SVG | Master vector source for the 2:1 OpenGraph GitHub Social Preview |
| [`assets/boresight-social-preview.png`](../assets/boresight-social-preview.png) | `1280 × 640` | Lossless PNG | **GitHub Repository Social Preview** (*Settings → General → Social preview*, exact 2:1 OpenGraph) |
| [`assets/boresight-atlas-dark.png`](../assets/boresight-atlas-dark.png) | `1440 × 900` | Lossless PNG | README Visual Tour hero: 5-Lens Command Deck Lens 1 Semantic Map with Optical Starburst & Intelligence Rail (`/`) |
| [`assets/boresight-atlas-light.png`](../assets/boresight-atlas-light.png) | `1440 × 900` | Lossless PNG | README Visual Tour: Light Archival Vellum (`#F6F4ED`) optical theme on Semantic Map (`/?lens=semantic&report=341876`) |
| [`assets/boresight-enrich-dark.png`](../assets/boresight-enrich-dark.png) | `1440 × 900` | Lossless PNG | README Visual Tour: Interactive Multi-Scanner & SBOM Enricher (`/enrich`) with P0 KEV + H1 precedents + Nuclei CLI + ATT&CK/OWASP/SigmaHQ |
| [`assets/boresight-polar-dark.png`](../assets/boresight-polar-dark.png) | `1440 × 900` | Lossless PNG | README Visual Tour: Lens 2 Original Optical Polar Reticle (`/`, `[2]`) |
| [`assets/boresight-cve-risk-dark.png`](../assets/boresight-cve-risk-dark.png) | `1440 × 900` | Lossless PNG | README Visual Tour: Lens 5 CVE Year × log-EPSS Risk Matrix (`/`, `[5]`) |
| [`assets/boresight-workbench-dark.png`](../assets/boresight-workbench-dark.png) | `1440 × 900` | Lossless PNG | README Visual Tour: Local Intelligence Workbench (`/analyst`) with live ASMIE analysis & citations |
| [`assets/boresight-library-dark.png`](../assets/boresight-library-dark.png) | `1440 × 900` | Lossless PNG | README Visual Tour: 11-Source Knowledge & Payloads Library (`/payloads`) |
| [`frontend/public/favicon.svg`](../frontend/public/favicon.svg) | `32 × 32` | Vector SVG | Browser tab reticle icon derived directly from `boresight-logo.svg` |

---

## 3. Color System & Badge Palette

### 3.1 Dark & Light Instrument Tokens

| Token | Role | Dark Mode (Primary) | Light Mode (`-light.svg`) | Usage |
| :--- | :--- | :---: | :---: | :--- |
| `surface-0` | Canvas Substrate | `#11110E` | `#F6F4ED` | Primary obsidian canvas / archival vellum light ground |
| `surface-1` | Elevated Panel / Bay | `#171612` | `#FFFFFF` | Sidebars, telemetry bays, light cards, shields.io `labelColor` |
| `surface-2` | Control / Pill Surface | `#201E18` | `#E6E2D6` | Segmented controls, shields.io neutral `color` |
| `border-subtle` | Architectural Hairline | `#322F25` | `#D8D3C5` | `1px` frames, tick rings, structural dividers |
| `border-strong` | Emphasized Hairline | `#4D4839` | `#B8B2A2` | Active reticle arcs, secondary emphasis |
| `ink-primary` | Headline / Primary Copy | `#EFE6D0` | `#151411` | Warm phosphor parchment / deep charcoal ink |
| `ink-muted` | Secondary / Metadata | `#918A77` | `#5C574B` | Timestamps, coordinates, telemetry labels |
| `accent-signal` | **Bore Vermilion** | `#FF622E` | `#D94616` | Focal reticle pip, active selection, version/engine badges |
| `accent-local` | **Local-Lock Emerald** | `#5EC98B` | `#1B7A4A` | `0 CLOUD · LOCAL · HMAC ✓` attestation lock & status badge |
| `accent-kev` | **KEV Crimson** | `#FF3B30` | `#C92A22` | CISA KEV exploited-in-the-wild & critical severity pips |
| `accent-amber` | **Warning Amber** | `#E6A83A` | `#B87B14` | Medium severity, `EPSS >= 10%`, informative/N/A risk caution |

### 3.2 `shields.io` Badge Palette (`style=flat-square`)

- **Label Background (`labelColor`)**: `171612`
- **Neutral Value Background (`color`)**: `201E18` (CI, License, Corpus, Vectors, Trainset)
- **Focal Accent (`color`)**: `FF622E` (Version `v0.6.0`, Engine `ASMIE v0.4.0`)
- **Offline Lock Accent (`color`)**: `5EC98B` (Runtime `100% Offline · 0 Cloud`)

### 3.3 Self-Hosted Typography

- **Web SPA**: Local variable WOFF2 **Recursive** (`frontend/public/fonts/`, SIL OFL, zero Google Fonts requests) covering sans (`MONO 0`), semi-mono HUD (`MONO 0.5`), and code/telemetry (`MONO 1`) with `tabular-nums`.
- **Vector Assets**: System-clean Swiss grotesque (`'Inter', 'SF Pro Display', -apple-system, 'Segoe UI', 'Helvetica Neue', sans-serif`) and technical mono (`'JetBrains Mono', 'Noto Sans Mono', 'SFMono-Regular', 'Menlo', 'Consolas', monospace`) with zero remote `@import`.

---

## 4. GitHub Repository Metadata & `gh repo edit`

### Primary Description (SERP-Optimal, 205 chars)

```text
🎯 100% local offensive/defensive security intelligence engine & 5-lens command deck powered by ASMIE assembly: 15K+ H1 reports, CVEs/KEV, MCP, Ollama/Anthropic, Int8 RAG & offline SARIF/SBOM/OCSF enricher.
```

### Dense SEO Alternative (238 chars, `<= 350` max)

```text
🎯 100% local, zero-cloud offensive-security intelligence engine & 5-lens optical command deck powered by ASMIE v0.4.0 assembly. 15,316 HackerOne reports, 11 infosec feeds, 74K Int8 RAG vectors, MCP/OpenAI APIs & 61.6K LoRA trainsets.
```

### Exact 20 High-Intent GitHub Topics

`offensive-security`, `bug-bounty`, `hackerone`, `vulnerability-research`, `cybersecurity`, `threat-intelligence`, `cve`, `cisa-kev`, `nuclei`, `mitre-attack`, `red-team`, `appsec`, `local-llm`, `offline-first`, `rag`, `mcp-server`, `sqlite`, `assembly`, `asmie`, `zero-cloud`

### One-Command GitHub Metadata Sync (`gh repo edit`)

```bash
gh repo edit xonoxitron/boresight \
  --description "🎯 100% local offensive/defensive security intelligence engine & 5-lens command deck powered by ASMIE assembly: 15K+ H1 reports, CVEs/KEV, MCP, Ollama/Anthropic, Int8 RAG & offline SARIF/SBOM/OCSF enricher." \
  --enable-discussions \
  --add-topic offensive-security --add-topic bug-bounty --add-topic hackerone \
  --add-topic vulnerability-research --add-topic cybersecurity --add-topic threat-intelligence \
  --add-topic cve --add-topic cisa-kev --add-topic nuclei --add-topic mitre-attack \
  --add-topic red-team --add-topic appsec --add-topic local-llm --add-topic offline-first \
  --add-topic rag --add-topic mcp-server --add-topic sqlite --add-topic assembly \
  --add-topic asmie --add-topic zero-cloud
```

### Social Preview Upload Checklist

1. Navigate to `https://github.com/xonoxitron/boresight/settings` → **Social preview → Edit → Upload an image**.
2. Upload [`assets/boresight-social-preview.png`](../assets/boresight-social-preview.png) (`1280 × 640`, exact 2:1 lossless PNG).
3. Keep Secret Scanning, Push Protection, Private Vulnerability Reporting, and Releases enabled.

---

## 5. Cross-Repo `xonoxitron` 9-Pillar Cybersecurity Suite Positioning

| Pillar | Repository | Emoji | Tag / Release | Relationship to Boresight |
| :---: | :--- | :---: | :---: | :--- |
| `0A` | [`ASMIE`](https://github.com/xonoxitron/asmie) | `⚡` | `v0.5.0` | Bare-metal Assembly/C99 LLM inference engine (2.9 KB MCU to 671B MoE); embedded native inference substrate (`libasmie`, `ASPX`, `.asml` LoRA) |
| `0B` | [**`BORESIGHT`**](https://github.com/xonoxitron/boresight) *(this repository)* | `🎯` | `v0.6.0` | Offline threat intelligence, int8 vector search & SARIF enricher (`15,316` H1 reports, `11` feeds, `6,354` CVEs, `74,840` Int8 vectors, MCP `2025-06-18`) |
| `0C` | [`METAMORPH`](https://github.com/xonoxitron/metamorph) | `💀` | `v3.2.0` | Autonomous zero-day research & PoV factory; exchanges `xonoxitron.metamorph.prior-art.v1` bundles bidirectionally with Boresight |
| `0D` | [`BOUNTY-REPORT-STUDIO`](https://github.com/xonoxitron/bounty-report-studio) | `🛡️` | `v1.3.0` | Zero-dep offline Bug Bounty & Vulnerability Disclosure Workbench; ingests KEV-enriched Boresight SARIF 2.1.0 into redacted disclosure dossiers |
| `1` | [`IRONFORGE`](https://github.com/xonoxitron/ironforge) | `🔥` | `v0.4.0` | Pre-deploy build, TR39/MCP context.lock, Datalog SBM & ProofLock foundry; consumes `boresight export --target ironforge-cti-pack` & feeds SARIF/SBOMs into `boresight enrich` |
| `2` | [`CAISSON`](https://github.com/xonoxitron/caisson) | `🏗️` | `v0.1.1` | Watertight LangSec parser & Wasm sandbox foundry (`.bee` & C7 WASI); consumes `boresight export --target caisson-pov-seed` as untrusted PoV input (`NO_AI_AUTHORED_SPECS`) |
| `3` | [`CAPLOCK`](https://github.com/xonoxitron/caplock) | `🔐` | `v0.4.0` | Cross-OS L7 Biscuit capability proxy, FIDES taint & keyless LLM/MCP broker; wraps Boresight MCP (`mcp://boresight`) & feeds `audit-mcp` into `boresight enrich --format caplock` |
| `4` | [`BULKHEAD`](https://github.com/xonoxitron/bulkhead) | `⚓` | `v0.4.0` | Linux eBPF CO-RE flight recorder, Dinic min-cut containment & RAM-KEV; consumes `boresight export --target bulkhead-kev-catalog` & feeds `RamKevReport` / OCSF into `boresight enrich` |
| `5` | [`SHEARWALL`](https://github.com/xonoxitron/shearwall) | `🧱` | `v0.1.0` | Silicon-to-Supercluster dynamic hardening engine, live probe & global compliance; feeds SARIF 2.1.0 posture findings into `boresight enrich` |

> See the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 ready-to-run cross-repo architectures. Related companion: [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel) (`MIT`).

---

## 6. SEO / SEM Keyword Clusters & Launch Copy

| Cluster | High-Intent Search Queries | Primary Landing Sections |
| :--- | :--- | :--- |
| **Offline Bug Bounty & H1 Intel** | *offline hackerone database*, *local bug bounty intelligence*, *pre-report triage duplicate check*, *5-lens optical command deck* | Hero, Visual Tour, Corpus & Lateral Feeds |
| **Local Security RAG & MCP** | *offline security mcp server*, *mitre attack owasp rag*, *sqlite fts5 int8 vector search*, *air-gapped vulnerability knowledge base* | Architecture, 360° Embeddability, `examples/04_mcp_clients` |
| **Bare-Metal ASMIE & LoRA** | *asmie local llm*, *cpu q4_0 constrained json decoding*, *peft to asml lora*, *security fine-tuning dataset 60k* | ASMIE Correlation, Benchmarks, `examples/08_` & `09_` |
| **Purple Team & CVE Triage** | *offline cisa kev epss nuclei lookup*, *sigmahq owasp wstg mapping*, *ci sarif security gate offline* | 11 Lateral Sources, `examples/02_python_sdk` & `03_cli_workflows` |

### Verified Headline Proof Points (Safe to Cite Anywhere)

- **Corpus Scale**: `15,316` HackerOne reports (`100%`, `14,911` CWEs, recovering `2,676` summary-only disclosures), `43,082` fence-aware passages, `10,088` lateral entries across `11` feeds (`0.40%` null-class across `Exploit-DB`, `HackTricks`, `PayloadsAllTheThings`, `OWASP-CheatSheets`, `MITRE-CWE`, `MITRE-ATTACK`, `OWASP-WSTG`, `MITRE-CAPEC`, `GTFOBins`, `SigmaHQ`, `LOLBAS`), `6,354` CVEs (`5,111` Nuclei YAML, `1,863` KEV, `6,351` EPSS, OSV SemVer + offline CVSS 3.x), `28,378` `entity_links` edges, `2,006,593` Chaos subdomains, `74,840` 384d Int8 vectors (`0` orphans), `61,572`-record 5-track zero-drift / `0.00%`-leak ML trainset (`114 MiB`), `392 MiB` (`532/532` SHA-256) portable pack.
- **Measured Performance**: Retrieval v4 + NaN/FFI-safe native C99 AVX2/AVX-512 VNNI/NEON Int8 SIMD (**`29.04 MB`** RAM, `5.0x` cut, `3.81 ms` dense scoring, `2.24x` pthread tiling at `n>=65536`): **`100%` Exact-ID Hit@1 (`9/9`, `16.0 ms`)**, **`0.9833` NL MRR@10 (`100%` Hit@5)**, **`1.0000` Acronym MRR/P@10 (`IMDS=1.00`)**, **`13.6x-1,506x` SQL speedups** (`data_version()` `0.014 ms`, `get_graph()` `1.51 s` cold / `0.018 ms` warm, `semantic_map()` `0.049 ms` warm), ASMIE `v0.4.0` Q4_0 `33.44 tok/s` prefill / `11.61 tok/s` decode (`0.019 s` mmap), **`439.5x`** faster 100% RFC 8259 JSON bitset FSM (`2,734,848/2,734,848` exact matches, `0` false allows/bans), **`89.8x`** `ASPX` prefix restore / **`22.0x`** TTFT speedup, **`1.32 us/op`** `.asml` LoRA hot-swap (`379K swaps/s`), **`6/6`** exact 18-class ENUM accuracy, ONNX INT8 `98.8%` triplet accuracy (`3.67 ms/q`), pure Rust `ARAG v1` **`2.04 ms`** (`7.51M vec/s`), C99 **`3.43 ms`** (`4.47M vec/s`), Go `7.98 ms`, Node 25 `14.47 ms`, **`92/92` pytest + `38/38` Vitest + `0` `axe-core` critical/serious WCAG 2.1 AA violations + `30/30` red-team defended + `6/6` live LLM eval + `0` Bandit issues** with **0 external browser or runtime network requests**, strict offline CSP, **24-point version parity**, **50/50 immutable 40-char Action SHA pins**, and **0 `U+2014` em-dashes** enforced in CI.
