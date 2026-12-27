<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/boresight-banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/boresight-banner-light.svg">
  <img alt="Boresight: 100% Local Offensive-Security Intelligence Engine powered by ASMIE" src="assets/boresight-banner-dark.svg" width="100%">
</picture>

<br/><br/>

[![CI](https://img.shields.io/github/actions/workflow/status/xonoxitron/boresight/ci.yml?branch=main&style=flat-square&label=CI&labelColor=171612&color=201E18)](https://github.com/xonoxitron/boresight/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/Version-v0.6.0-FF622E?style=flat-square&labelColor=171612)](https://github.com/xonoxitron/boresight/releases/tag/v0.6.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-201E18?style=flat-square&labelColor=171612)](LICENSE)
[![Engine](https://img.shields.io/badge/Engine-ASMIE%20v0.4.0-FF622E?style=flat-square&labelColor=171612)](https://github.com/xonoxitron/asmie)
[![Corpus](https://img.shields.io/badge/Corpus-15%2C316%20H1%20%2B%2011%20Feeds-201E18?style=flat-square&labelColor=171612)](#corpus--lateral-feeds)
[![Vectors](https://img.shields.io/badge/Vectors-74%2C840%20Int8%20(ARAG%20v1)-201E18?style=flat-square&labelColor=171612)](#360-embeddability)
[![MCP](https://img.shields.io/badge/MCP-16%20Tools%20%2B%205%20Resources-201E18?style=flat-square&labelColor=171612)](#2-dual-mcp-servers-stdio--streamable-http--agent-skill)
[![Runtime](https://img.shields.io/badge/Runtime-100%25%20Offline%20%C2%B7%200%20Cloud-5EC98B?style=flat-square&labelColor=171612)](SECURITY.md)

<p>
  <strong>Every disclosed bug, zeroed to bare metal.</strong><br/>
  100% local, zero-cloud offensive-security intelligence engine and 5-lens optical command deck powered natively by <strong>ASMIE v0.4.0</strong> (ISO C99 + hand-tuned AVX2/NEON/RVV assembly) over <strong>15,316 HackerOne reports</strong>, <strong>11 lateral infosec feeds</strong>, <strong>6,354 CVEs</strong>, and <strong>74,840 Int8 vectors</strong>.
</p>

<p>
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="#first-class-operator-workflows"><strong>Hunt &amp; Enrich</strong></a> ·
  <a href="#visual-tour"><strong>Visual Tour</strong></a> ·
  <a href="#architecture"><strong>Architecture</strong></a> ·
  <a href="#built-on-asmie-v040-deep-bare-metal-correlation"><strong>ASMIE Correlation</strong></a> ·
  <a href="#corpus--lateral-feeds"><strong>Corpus &amp; Feeds</strong></a> ·
  <a href="#360-embeddability"><strong>360° Embeddability</strong></a> ·
  <a href="#empirical-benchmarks"><strong>Benchmarks</strong></a> ·
  <a href="#exhaustive-examples-matrix"><strong>Examples</strong></a> ·
  <a href="#unified-7-tool-xonoxitron-cybersecurity-suite"><strong>Suite</strong></a> ·
  <a href="llms.txt"><strong>llms.txt</strong></a>
</p>

</div>

---

> **Authorized Use Disclaimer.** Provided "as is", without warranty. **Any use against a system without explicit authorization is misuse** and is not endorsed, supported, or authorized by the authors. Subdomain lists and CVE version matches are **not** a statement of scope or proof of exploitability. Confirm scope against the target program's published policy, test only authorized systems in isolated or sanctioned environments, and follow coordinated disclosure. Full terms: [`DISCLAIMER.md`](DISCLAIMER.md).

---

## Why Boresight?

Security research copilots usually force a compromise: send sensitive target findings to cloud LLMs, or rely on static keyword lookup over fragmented feeds.

**Boresight** collapses the full vulnerability intelligence stack into one **100% offline, single-file SQLite + native C99 AVX2/AVX-512 VNNI/NEON SIMD + bare-metal ASMIE v0.4.0 runtime** (`295 MiB` database, `29.04 MB` 4-scope Int8 RAM, `0` outbound runtime requests, `0` remote fonts, `0` OAuth walls) that runs identically as a **mandatory `axe-core` WCAG 2.1 AA 5-Lens Optical Command Deck, Multi-Scanner Enricher & Engagement Workspace** (Dark Obsidian + Light Archival Vellum), an IDE **16-Tool MCP `2025-06-18` + 5 Resources** server, a drop-in **OpenAI `/v1/*` + Ollama `/api/*` + Anthropic `/v1/messages`** local AI endpoint with **incremental streaming tool calling**, a zero-server Python SDK (`BoresightKB` + `AsyncBoresightKB`), and a `392 MiB` (`532/532` SHA-256) portable pack readable directly from **Rust (`2.04 ms`), C99 (`3.43 ms`), Go (`7.98 ms`), and Node.js (`14.47 ms`)**:

| Layer | Static Lookup / Cloud Copilots | **Boresight (`v0.6.0`)** |
| :--- | :--- | :--- |
| **1-Command Onboarding, Installers & Ops** | Complex manual setup or cloud SaaS walls | **`boresight init --embedder-only`** (~22 MiB MiniLM INT8 instant start) or **`boresight init`** (SHA-256 verified full ASMIE LLM), **self-contained PEP 561 wheels (`py.typed` + `_data/`), Homebrew (`boresight.rb`), Nix (`flake.nix`), POSIX/PowerShell installers, reusable GitHub Action (`action.yml`)**, split `:ro` corpus + **`BORESIGHT_STATE_DB`**, **`boresight hunt`**, **`boresight enrich --baseline --fail-on-new`**, **`boresight triage --cvss-vector --template h1\|bugcrowd\|intigriti\|jira\|ghsa`** (deterministic without LLM), `engagement export --format bundle`, `export --target ...`, `doc`, `receipts`, and `backup`/`restore` |
| **Bare-Metal AI Reasoning & Hardened Protocols** | Cloud APIs or slow unconstrained CPU decode | Native [**ASMIE v0.4.0**](https://github.com/xonoxitron/asmie) (`Qwen2.5-Coder-3B-Instruct Q4_0`, `x86_64-avx2-fma`), **`439.5x` faster 100% RFC 8259 bitset JSON FSM (`2,734,848/2,734,848` exact matches, `0` false allows/bans, `.npz` warm cache)**, hardened **`_RadixPrefixCache`** (LRU disk cap, internal-only disk allowlist), FIFO `_ContextPool` (`50.1 ms` cancel), **`1.32 us`** `.asml` LoRA hot-swap, live Linux **`seccomp-bpf` + Landlock** sandbox, **`30/30` red-team defense (`0.0%` breakout)**, fail-closed `BORESIGHT_API_TOKENS` + RFC 6750 `401`/`403` + bounded `/metrics` + probe-isolated `/readyz` + Receipt Ledger v3, **MCP `2025-06-18`** (per-principal quotas, SSE progress, `outputSchema`, completions), and **incremental streaming tool calls** across OpenAI/Ollama/Anthropic |
| **Retrieval v4, Native C99 SIMD & Graph** | Keyword-only FTS5 or 144 MB FP32 caches | **Retrieval v4** + **NaN/FFI-safe native C99 AVX2/AVX-512 VNNI/NEON Int8 SIMD kernel** (`5.0x` RAM cut `143.7 -> 29.04 MB`, `3.81 ms` dense score, `2.24x` pthread tiling at `n>=65536`) + **`28,378` `entity_links` graph edges** (active SigmaHQ & Exploit-DB hops + CWE hub quotas): **`100%` Exact-ID Hit@1 (`9/9`, `16.0 ms`)**, **`100.0%` NL Hit@5 (`0.9833` MRR)**, **`1.0000` Acronym MRR/P@10 (`IMDS=1.00`)**, **`78.0%` de-leaked pairwise acc**, zero operational cache thrashing (`data_version()` `0.014 ms`), **`2.04 ms`** pure Rust `ARAG v1` (`7.51M vec/s`) |
| **Corpus Fidelity & Zero-Drift Trainset** | Drops summary-only reports; single payload source | **100% of `15,316` HackerOne reports** (`97.4%` CWE coverage `14,911/15,316`, recovering **`2,676` summary-only write-ups**), `43,082` passages, `6,354` CVEs (`5,111` sparse Nuclei YAML, `1,863` KEV, `6,351` EPSS, OSV SemVer + offline CVSS 3.x), **`10,088` entries across 11 lateral feeds** (`0.40%` null-class rate, `175` CAPEC->ATT&CK links recovered), **`74,840` Int8 vectors**, and **`61,572`-record zero-drift 5-track trainset** (`0 / 11,437` `0.00%` verbatim/substring title leak, `100%` `6,002/6,002` schema-valid `16/16` tools, `99.96%` unique DPO negatives) |
| **360° Portability, Mandatory `axe-core` WCAG AA & Packs** | Coupled to cloud web stacks and external CDNs | **5 offline consumption surfaces** + **`392 MiB` (`532/532` SHA-256)** Portable Pack (`52/52` canonical indexes, bundled Chaos subdomains + logos, FD-pinned `immutable=1` verify, `trusted_schema=OFF`), **mandatory vendored `axe-core` WCAG 2.1 AA** (`0` critical/serious violations across Dark Obsidian & Light Archival Vellum, mobile `390x844`, 6 modals, populated views), O(1) `SpatialGrid` + lasso select, **`149.76 kB`** (`46.11 kB` gz) initial `/` bundle (Vite 8 Rolldown), `/enrich` Policy Gate & Diff (incl. `BULKHEAD` & `CAPLOCK`), `/workspace` signed `.zip` bundles + scan trend chart, and `/triage` FIRST CVSS 3.1 calculator |

---

## Visual Tour

All views render from a 100% self-hosted Vite/React/TypeScript SPA (`frontend/dist/`) under strict offline `Content-Security-Policy` (`script-src 'self'`), local WOFF2 `Recursive` fonts, local program logos, strict Markdown XSS/remote-image neutralization, **Dark Obsidian (`#11110E`) & Light Archival Vellum (`#F6F4ED`)** optical themes (`[T]`), bidirectional URL deep-linking, global shortcuts (`F`/`/`/`?`/`T`/`Esc`), and **0 external browser requests** (verified across all 5 Command Deck lenses and `/enrich` at `1440×900` and `1024×768` via headless Chrome Playwright).

<div align="center">
  <img src="assets/boresight-atlas-dark.png" alt="Boresight 5-Lens Command Deck: Semantic Map with Optical Starburst and Intelligence Rail" width="100%">
  <p><sub><strong>5-Lens Command Deck · Lens 1 Semantic Map (<code>/</code> · Dark Obsidian)</strong> · High-DPI 2D PCA canvas plotting all 18,972 vectors (15,316 H1 reports + 1,793 lateral diamonds + 1,863 CISA KEV crimson rings) with live Optical Starburst neighbors and cross-linked MITRE ATT&amp;CK / OWASP / SigmaHQ Intelligence Rail.</sub></p>
</div>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/boresight-enrich-dark.png" alt="Boresight Interactive Multi-Scanner and SBOM Enricher" width="100%"><br/>
      <sub><strong>Interactive Multi-Scanner Enricher (<code>/enrich</code>)</strong> · Drag-and-drop Nuclei, Burp, SARIF, Nmap &amp; CycloneDX/SPDX SBOM prioritization with P0 KEV KPI strip, Nuclei CLI, H1 precedents, MITRE ATT&amp;CK/CAPEC, OWASP fixes, SigmaHQ rules, and 1-click <code>.md/.json/.sarif</code> export.</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/boresight-atlas-light.png" alt="Boresight Light Archival Vellum Optical Theme on Semantic Map with Deep-Linked Starburst" width="100%"><br/>
      <sub><strong>Light Archival Vellum Optical Theme (<code>/?lens=semantic&amp;report=341876</code>)</strong> · Full <code>#F6F4ED</code> archival paper theme toggled via <code>[T]</code> across all 5 Canvas/SVG lenses with bidirectional URL deep-linking restoring report <code>#341876</code>'s Optical Starburst &amp; Intelligence Rail on load.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/boresight-polar-dark.png" alt="Boresight Lens 2 Original Optical Polar Reticle" width="100%"><br/>
      <sub><strong>Lens 2 Optical Polar Reticle (<code>/</code> · <code>[2]</code>)</strong> · Original 72-tick concentric optical instrument with 18 class arcs, proportional outer weakness ring, 360° drill-down focus, and ATT&amp;CK / OWASP / SigmaHQ rail.</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/boresight-cve-risk-dark.png" alt="Boresight Lens 5 CVE Year x EPSS Risk Matrix" width="100%"><br/>
      <sub><strong>Lens 5 CVE Risk Matrix (<code>/</code> · <code>[5]</code>)</strong> · Interactive Year × log-EPSS scatter matrix over all 6,354 CVEs (1,863 CISA KEV, 5,111 Nuclei checks) with optical lock reticle and live Nuclei YAML preview.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/boresight-workbench-dark.png" alt="Boresight Local Intelligence Workbench" width="100%"><br/>
      <sub><strong>Local Intelligence Workbench (<code>/analyst</code>)</strong> · Multi-turn ASMIE v0.4.0 ReAct agent with SSE token stream, collapsible tool calls, inline <code>#report_id</code> citations, 1-click <code>Export .md/.json</code>, and verified green <code>HMAC-SHA256</code> receipts.</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/boresight-library-dark.png" alt="Boresight 11-Source Knowledge & Payloads Library" width="100%"><br/>
      <sub><strong>11-Source Knowledge &amp; Payloads Library (<code>/payloads</code>)</strong> · Filterable 10,088-entry offensive/defensive library spanning Exploit-DB, HackTricks, PayloadsAllTheThings, OWASP, MITRE ATT&amp;CK/CWE/CAPEC, GTFOBins, SigmaHQ, and LOLBAS.</sub>
    </td>
  </tr>
</table>

---

## Quickstart

Start from a fresh clone in **3 commands**: choose the lightweight **~22 MiB embedder-only profile** for instant hybrid search, `/enrich`, `/hunt`, and Command Deck UX, or the **full ASMIE v0.4.0 local LLM profile** (`1.86 GiB` verified SHA-256 `Qwen2.5-Coder-3B Q4_0`):

```bash
# 1. Clone Boresight with ASMIE v0.4.0 bare-metal submodule
git clone --recurse-submodules https://github.com/xonoxitron/boresight.git
cd boresight

# 2. Build Python 3.12 virtualenv, ASMIE v0.4.0 native library (CMake Release + CTest), C99 SIMD kernel, and offline SPA
make setup && make asmie && make native && make frontend

# Or use the zero-stress cross-platform installers (Linux/macOS/Windows, Homebrew, Nix):
#   POSIX (Linux/macOS): ./scripts/install.sh --embedder-only
#   Windows PowerShell : .\scripts\install.ps1 -EmbedderOnly
#   Homebrew / Nix     : packaging/homebrew/boresight.rb  |  nix develop / nix build .#boresight

# 3A. Instant ~22 MiB start (all-MiniLM-L6-v2 INT8 ONNX embedder only, no 1.86 GiB LLM download):
.venv/bin/boresight init --embedder-only
#     (Or attach a portable pack archive in the same step:
#      .venv/bin/boresight init --embedder-only --from-pack boresight-pack.tar.gz)

# 3B. Or pull the full verified SHA-256 local ASMIE v0.4.0 stack (Qwen2.5-Coder-3B Q4_0 + MiniLM INT8):
.venv/bin/boresight init
#     Inspect or verify model digests anytime without network I/O:
.venv/bin/boresight models list && .venv/bin/boresight doctor --fast
```

### Launch the 100% Local Command Deck, Enricher, MCP & AI Server

```bash
# Starts loopback 127.0.0.1:8787 with BORESIGHT_OFFLINE=1 & strict offline CSP
make serve

# Read-only mode (ideal for shared volumes, Docker bind mounts, or multi-worker setups)
make serve READONLY=1

# Optional: hot-swap a SHA-256-attested ASMIE v0.4.0 .asml LoRA adapter
.venv/bin/boresight serve --host 127.0.0.1 --port 8787 \
  --lora data/models/lora/boresight-sec-r16.asml
```

Open **`http://127.0.0.1:8787`** for the 5-Lens Command Deck (`/`), **Interactive Scanner Enricher (`/enrich`)**, Local Intelligence Workbench (`/analyst`), Pre-Report Triage & Drafts (`/triage`), Corpus & Private Notes (`/browse`), Defense Bypasses (`/bypasses`), 11-Source Library (`/payloads`), CVE Explorer (`/cves`), and Bare-Metal System Console (`/system`). Press `?` for shortcuts, `F`/`/` to search anywhere, or `T` to toggle Dark Obsidian / Light Archival Vellum.

---

## First-Class Operator Workflows

Boresight `v0.6.0` ships dedicated 1-command workflows across CLI, REST v1, Python SDK, MCP, and the web UI:

```bash
# 1. Target Attack Dossier (history, payout quartiles, Chaos hosts, stack CVEs/KEV, playbooks, bypasses, ATT&CK/OWASP/SigmaHQ)
.venv/bin/boresight hunt Shopify --focus "webhook SSRF" --tech "nginx 1.24" --out shopify-dossier.md

# 2. Multi-Scanner & SBOM Offline Enricher (Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, CycloneDX/SPDX SBOM)
#    Enriches P0-KEV..P3-INFO, H1 precedents, Nuclei CLI, OWASP fixes & SigmaHQ; exits 2 on CI policy breach!
.venv/bin/boresight enrich nuclei-scan.jsonl --fail-on kev --md-out triage.md --sarif-out enriched.sarif

# 3. Pre-Submission Triage + Submission-Ready Disclosure Draft (.md with OWASP CheatSheets fixes)
.venv/bin/boresight triage \
  --title "SSRF in PDF export allows reading AWS IMDSv1 metadata" \
  --desc "Injecting an iframe targeting http://169.254.169.254/latest/meta-data/ renders IAM credentials in the exported PDF." \
  --program Shopify --weakness SSRF --severity high --draft --out draft.md

# 4. Retrieval v4 Exact-ID & Hybrid Search (100% Exact-ID Hit@1 across CVE/CWE/ATT&CK/CAPEC/WSTG/#id)
.venv/bin/boresight search "CVE-2024-3400" --mode hybrid --format json
.venv/bin/boresight search "SSRF AWS metadata 169.254 bypass" --mode hybrid --limit 8
.venv/bin/boresight search "credential dumping lsass" --source MITRE-ATTACK --limit 5

# 5. Grounded ASMIE Q&A & Private Engagement Notes
.venv/bin/boresight ask "How have researchers bypassed Shopify SSRF or webhook filters?" --program Shopify
.venv/bin/boresight add-doc ./notes/oauth-state-fixation.md --program acme --class AUTH --severity high --tags oauth,login
```

---

## Architecture

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/boresight-arch-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/boresight-arch-light.svg">
  <img alt="Boresight 100% Local Offline Architecture and ASMIE v0.4.0 Correlation" src="assets/boresight-arch-dark.svg" width="100%">
</picture>
</div>

### Security & Offline Invariants

- **Strict Runtime Offline Boundary (`BORESIGHT_OFFLINE=1` default)**: Zero outbound network sockets from `boresight serve [--readonly]`, `boresight mcp-stdio`, `BoresightKB`, or the web UI. External corpus refreshes and verified model pulls happen exclusively inside explicit CLI commands (`boresight models pull`, `boresight init`, `scripts/boresight_ingest.py`, `make sync`).
- **Strict Offline CSP, XXE & Archive Guards**: Pure ASGI `_SecurityHeadersMiddleware` emits `Content-Security-Policy` (`default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`. `/api/v1/enrich` rejects XML `<!DOCTYPE`/`<!ENTITY` XXE (`400`) and bodies `> 10 MiB` (`413`); `pack import` blocks zip-slip, tar-slip, and symlink escapes; SSE disconnect propagation cancels abandoned ASMIE generations cleanly.
- **Prompt-Injection & XSS Hardening**: Third-party write-ups are sanitized of raw ChatML/Llama3/Gemma3/Phi4 control tokens (`<|im_start|>`, `<|im_end|>`, `<|endoftext|>`) and invisible Unicode bidi/tag characters, and enclosed inside per-request nonce `<untrusted_data nonce="...">` XML delimiters before entering ASMIE across all 7 LLM routes (`30/30` adversarial red-team vectors defended). The SPA renders Markdown with raw HTML disabled, `javascript:` URIs stripped, and remote `<img>` tracking pixels rewritten into safe `rel="noopener noreferrer nofollow"` links.
- **Hardened Loopback & MCP Guards**: Server binds `127.0.0.1:8787` by default (optional `BORESIGHT_API_TOKEN` accepts both `Authorization: Bearer` and `x-api-key`). `POST /api/mcp` enforces `Origin` validation (`403`), `64 KiB` body cap (`413`), max `10` JSON-RPC batch items (`400`), and `POST`-only dispatch (`405`).
- **Tamper-Evident `HMAC-SHA256` Receipts**: Every agent, MCP, hunt, enrich, triage, and tool invocation emits a hash-chained `HMAC-SHA256` receipt (`chain_valid=true`, flipping on 1-byte mutation) signed with a local `0600` key (`data/.receipt_key`).

Full specification: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`db/schema.sql`](db/schema.sql) · [`SECURITY.md`](SECURITY.md).

---

## Built on ASMIE v0.4.0: Deep Bare-Metal Correlation

Boresight tracks [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) (`v0.4.0`, commit `8bf2c1b`) directly as a git submodule (`git clone --recurse-submodules https://github.com/xonoxitron/boresight.git`) and wires all five bare-metal frontier subsystems end-to-end:

| # | ASMIE `v0.4.0` Pillar | Boresight Integration | Verified Hardware Result |
| :-: | :--- | :--- | :--- |
| **1** | **Bare-Metal `libasmie.so` (`AVX2/NEON/RVV`)** | Chained `ASMIE_0.1..0.4` ABI (`525 KB` `.so`, `114` exported symbols, `x86_64-avx2-fma`), `Qwen2.5-Coder-3B-Instruct Q4_0` (tiled prefill GEMM + fused SwiGLU), `threads=6`, `kv_dtype="i8"`, mandatory HF Rust `tokenizers` (`0.64 ms` vs C linear scan `4,764 ms`) + `ctx.generate_tokens()` | **`0.019 s`** `mmap` load · **`33.44 tok/s`** prefill · **`11.61 tok/s`** decode (`10.2-13.95 tok/s` live SSE) · **`46.5 MiB`** 2K arena |
| **2** | **`ARAG v1` Zero-Copy Vectors (`local_rag.c`)** | `vectors/asmie_rag_v1.bin` (`29.9 MB`, `74,840` 384d symmetric Int8 vectors + scales + L2 norms + trailing 32B SHA-256, 64B-aligned) matching `asmie/examples/19_local_rag_hybrid_search/local_rag.c` | Rust **`2.04 ms`** (`7.51M vec/s`) · C99 **`3.43 ms`** · Go **`7.98 ms`** · Node 25 **`14.47 ms`** · max cos err **`0.00075`** |
| **3** | **Hot-Swap `.asml` LoRA** | 5-track `61,572`-record trainset → PEFT → `asmie/tools/convert_to_asmie.py --export-lora --sha256` → `boresight serve --lora adapter.asml` (`BORESIGHT_LORA_SHA256` pinned) | **`1.32 us/op`** (`379,017 swaps/s` Python `ctypes`) · **`0.34 us/swap`** native C · `0` base copies |
| **4** | **CRC32 `ASPX` Radix Prefix Cache** | Static analyst/ReAct system + tool-schema prompts prefilled once via `ctx.prefix_save()` and restored across turns via `ctx.prefix_restore()` | **`89.8x`** faster prefix restore (`10,537.7 ms → 117.28 ms`) · **`22.0x`** TTFT speedup (`19.68 s → 0.895 s`) · **`74.6x`** on 32-tok prompt |
| **5** | **Zero-Malloc JSON / ENUM FSM & Crypto Hygiene** | RFC 8259 `AsmieGrammar.json()` for `/triage` & ReAct tool calls, `AsmieGrammar.enum(CLASS_ORDER)` for 18-class taxonomy, optional `BORESIGHT_TURBOQUANT=1` (3-bit FWHT KV), `ASMIE_CTX_FLAG_ZEROIZE_ON_FREE`, and `HMAC-SHA256` receipts | **`2/2`** 100% valid JSON extraction · **`6/6`** exact 18-class ground-truth match (`915-1,809 ms`) · tamper-evident receipt chain |

---

## Corpus & Lateral Feeds

All corpus tables, 6× FTS5 indexes, `74,840` Int8 vectors, `61,572` trainset records, and `392 MiB` (`532/532` SHA-256) portable pack checksums are locally built and verified (`PRAGMA integrity_check = ok`, `0` FK violations, `6/6` FTS5 `ok`).

### Primary Offensive Corpus (`data/boresight.db` · `295 MiB` WAL)

| Domain | Verified Scale | Key Coverage Details |
| :--- | ---: | :--- |
| **HackerOne Reports** | **`15,316 / 15,316`** (`100%`) | `12,589` HTTP 200 disclosures (`9,913` body + `3,825` summary, recovering **`2,676` summary-only write-ups**), `2,727` terminal 404/410, `430` programs, **`$4,975,146.52`** recorded bounties, `3,312` CVSS scores, **`14,911` CWE IDs (`97.4%`)**, `11,321` H1 weakness IDs, `255` duplicate-graph links, **`28,378` `entity_links` edges**, `12,589` `raw_json_gz` |
| **Write-Up Passages** | **`43,082`** | Fence-aware Markdown passages (`38,503` `origin='body'` + `4,579` `origin='summary'`) across `12,257` reports |
| **Defense Bypasses** | **`2,194` tags · `143` refs** | `1,700` bypass reports across 18 protection categories (`waf`, `csp`, `ssrf`, `2fa`, `fix`, ...) + `143` earlier-fix regression chains |
| **CVEs & Nuclei Checks** | **`6,354` CVEs · `433,428` map** | `5,111` sparse 7-dir Nuclei YAML templates (`13 MiB` vs 814 MiB), `1,863` CISA KEV (`620` KEV + check), `6,351` FIRST EPSS scores across 29 years |
| **Chaos Attack Surface** | **`2,006,593` subdomains** | `169` HackerOne programs (`data/subdomains/*.txt.gz`, `9.53 MiB`) + `340` local program logos (`data/logos/`) |
| **Dense Int8 Vectors** | **`74,840`** (`100%`, `0` orphans) | `15,316` reports + `43,082` sections + `10,088` techniques + `6,354` CVEs (`all-MiniLM-L6-v2` INT8, 384d) |
| **5-Track ML Trainset** | **`61,572` records** (`114 MiB`) | `sft_chat` (`17,158`), `tool_use_sft` (`3,081`, `16/16` tools), `embedding_triplets` (`11,437`, `0.00%` substring leak), `cpt_corpus` (`27,416`), `dpo_pairs` (`2,480`, `99.96%` unique) · `0` drift · `0` leaks |

### 11 Complementary Lateral Infosec Sources (`techniques` · `10,088` Entries · `312` Topics)

| Source | Entries | Topics | Offensive / Defensive Focus |
| :--- | ---: | ---: | :--- |
| **`Exploit-DB`** | `1,993` | `4` | Direct CVE-to-EDB references and verified modern webapp/remote exploits |
| **`HackTricks`** | `1,772` | `5` | Practical web, network, Linux, Windows, and AI pentesting methodologies |
| **`PayloadsAllTheThings`** | `1,157` | `64` | Ready-to-use exploitation payloads and WAF/filter bypass variants |
| **`OWASP-CheatSheets`** | `971` | `144` | Authoritative defensive engineering and remediation guidance |
| **`MITRE-CWE`** | `957` | `16` | Canonical software weakness taxonomy and root-cause definitions |
| **`MITRE-ATTACK`** | `935` | `39` | Enterprise, Mobile, and ICS STIX 2.1 tactics, mitigations, and detections |
| **`OWASP-WSTG`** | `706` | `13` | Web Security Testing Guide structured verification procedures |
| **`MITRE-CAPEC`** | `556` | `14` | Common Attack Pattern Enumeration and Classification |
| **`GTFOBins`** | `458` | `3` | Unix binary privilege escalation, breakout, and file-access primitives |
| **`SigmaHQ`** | `326` | `5` | High/critical and web/cloud SIEM detection rules |
| **`LOLBAS`** | `257` | `5` | Windows Living-Off-The-Land binaries, scripts, and libraries |

Refresh corpora or rebuild embeddings/trainsets/packs explicitly via CLI:

```bash
make sync            # Offline corpus sync (Phase A + 11 lateral feeds + Phase B resumable H1 backfill)
make sync-lateral    # Refresh the 10 lateral complementary infosec feeds only
make pipeline        # Incremental ONNX INT8 embeddings -> 5-track 61.6K trainset -> 392 MiB portable pack
```

---

## 360° Embeddability

Embed the exact same SQLite + Int8 vector knowledge base across **5 consumption surfaces** with zero cloud lock-in:

### 1. In-Process Python SDK (`BoresightKB` · Zero Server)

```python
from boresight.sdk import BoresightKB

with BoresightKB("data/boresight.db", readonly=True) as kb:
    dossier = kb.hunt_target("Shopify", focus="SSRF", technologies=["nginx 1.24"])
    enriched = kb.enrich_findings(open("nuclei.jsonl").read(), fmt="nuclei", fail_on="kev")
    hits = kb.hybrid_search(
        "bypass SSRF IPv4 allowlist via 302 redirect or DNS rebinding",
        scope="all", mode="hybrid", rrf_k=60, alpha=0.55, limit=8,
    )
    owasp = kb.hybrid_search("SSRF prevention allowlist", scope="techniques", source="OWASP-CheatSheets", limit=5)
    attack = kb.find_payloads(need="kerberoasting", source="MITRE-ATTACK", limit=5)
    neighbors = kb.similar_reports(341876, limit=5)
    bypasses = kb.find_bypasses(protection="ssrf", blocked_by="localhost allowlist")
    cves = kb.find_cves(["apache 2.4.49", "grafana 8.3.0"])
```

### 2. Dual MCP Servers (16 Tools + 5 `boresight://*` Resources) & Agent Skill

Install Boresight directly into Claude Code, Codex, Cursor, Antigravity, Windsurf, or Hermes as an Agent Skill:

```bash
npx skills add xonoxitron/boresight
```

Or generate validated Stdio/HTTP MCP configs for all 9 clients (`claude-code`, `claude-desktop`, `cursor`, `antigravity`, `windsurf`, `zed`, `codex`, `vscode`, `hermes`, plus `http`) and verify all 16 tools + 5 resources in one command (`make mcp-config` or `./examples/04_mcp_clients/bootstrap_mcp.sh --client all --out-dir /tmp/boresight-mcp --test`):

```json
{
  "mcpServers": {
    "boresight": {
      "command": "/path/to/boresight/.venv/bin/boresight",
      "args": ["mcp-stdio", "--readonly"],
      "env": {
        "BORESIGHT_DB": "/path/to/boresight/data/boresight.db",
        "BORESIGHT_OFFLINE": "1"
      }
    }
  }
}
```

Both Stdio (`boresight mcp-stdio`) and Streamable HTTP (`POST http://127.0.0.1:8787/api/mcp`) expose all **16 read-only `boresight_*` tools** (incl. `boresight_hunt_target` and `boresight_enrich_findings`, plus `hexbrain_*` aliases), **5 MCP Resources** (`boresight://stats`, `boresight://classes`, `boresight://report/{id}`, `boresight://cve/{id}`, `boresight://program/{name}` via `resources/list`, `resources/templates/list`, `resources/read`), **4 built-in prompts** (`hunt_program`, `check_finding`, `triage_scanner_output`, `analyze_cve`), and tamper-evident `HMAC-SHA256` receipts.

### 3. Drop-In AI Protocol APIs (OpenAI, Ollama & Anthropic with Native Tool Calling) & REST v1

Point any OpenAI SDK, Ollama client (Open WebUI, Continue.dev, Aider, Obsidian Copilot, LangChain `ChatOllama`, LlamaIndex), or Anthropic SDK directly at loopback `http://127.0.0.1:8787`, including native **function/tool calling** (`tools`/`tool_choice`/`tool_calls`/`tool_use`), `stop` / `stop_sequences`, and Anthropic `POST /v1/messages/count_tokens`:

```bash
# 1. OpenAI-compatible chat, native tool calling & 384d embeddings
export OPENAI_BASE_URL="http://127.0.0.1:8787/v1"
export OPENAI_API_KEY="local-offline"
curl -s http://127.0.0.1:8787/v1/chat/completions -H "Content-Type: application/json" \
  -d '{"model":"boresight-analyst","messages":[{"role":"user","content":"Top SSRF bypass vectors backed by H1 reports."}],"stream":false}'

# 2. Ollama-compatible catalog, tool calling, embeddings & RAG chat (/api/tags, /api/show, /api/embed, /api/chat)
export OLLAMA_BASE_URL="http://127.0.0.1:8787"
curl -s http://127.0.0.1:8787/api/tags | jq '.models[].name'
curl -s http://127.0.0.1:8787/api/embed -H "Content-Type: application/json" \
  -d '{"model":"all-minilm-l6-v2:int8","input":"OAuth redirect_uri parser differential"}'

# 3. Anthropic Messages API (/v1/messages w/ tool_use + 6-event SSE + /v1/messages/count_tokens)
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787"
export ANTHROPIC_API_KEY="local-offline"
curl -s http://127.0.0.1:8787/v1/messages/count_tokens \
  -H "Content-Type: application/json" -H "x-api-key: local" -H "anthropic-version: 2023-06-01" \
  -d '{"model":"boresight-analyst","messages":[{"role":"user","content":"How can a webhook fetcher prevent SSRF to cloud metadata?"}]}'
```

### 4. Composable CLI (`boresight`)

```bash
# Machine-readable JSONL piped into jq for CISA KEV + EPSS triage
.venv/bin/boresight search "remote code execution" --scope cves --limit 30 --format jsonl \
  | jq -r 'select(.kev == true) | [.id, .cvss, .epss, .title] | @tsv'
```

### 5. Portable Knowledge Pack (`392 MiB`) & Zero-Copy Rust / C99 / Go / Node `ARAG v1`

```bash
# Export, cryptographically verify (532/532 SHA-256 + 52 indexes + SQLite + 6x FTS5 + ARAG v1), and import air-gapped (dir, .tar.gz, or .zip)
.venv/bin/boresight pack export data/portable
.venv/bin/boresight pack verify data/portable/latest
.venv/bin/boresight pack import data/portable/latest /airgap/boresight.db --overwrite

# Query zero-copy ARAG v1 binary vectors directly from Rust (2.04 ms), C99 (3.43 ms), Go (7.98 ms), or Node 25 (14.47 ms)
cargo run --release --offline --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml --target-dir /tmp/boresight-rust-arag
make -C examples/07_portable_360_embed run && make -C examples/07_portable_360_embed clean
go run examples/07_portable_360_embed/go_arag_reader.go
node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs
```

---

## Empirical Benchmarks

Measured 100% locally on an **Intel Core i7-8850H** (6C/12T Coffee Lake, `x86_64-avx2-fma`, 62 GiB RAM, Ubuntu 24.04.5 LTS, `BORESIGHT_OFFLINE=1`). Complete methodology, before-vs-after Retrieval v4 tables, and footprint breakdown live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) and [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

### Retrieval v4, Native C99 SIMD & SQL Performance (`v0.2.0` -> `v0.3.0` -> `v0.6.0`)

| Metric (`eval_retrieval.py --strict` & `eval_suite.py --strict`, `readonly=True`) | `v0.2.0` | `v0.3.0` | **`v0.6.0` Measured** | Highlight |
| :--- | ---: | ---: | ---: | :--- |
| **Exact Security ID Hit@1 (`9/9` CVE/CWE/ATT&CK/CAPEC/WSTG/`#id`)** | `11.1%` (`216 ms`) | `100.0%` (`36.1 ms`) | **`100.0%` (`16.0 ms`)** | **`13.5x`** faster than `v0.2.0` |
| **Held-Out Cross-Scope Triplets (`scope='all'`, `N=100`, `seed=42`)** | `0.7802` (`406 ms`) | `0.8900` (`136.8 ms`) | **`0.9675` MRR (`41.35 ms`)** | **`96.0%`** Hit@1 · **`3.3x`** faster vs `v0.3.0` |
| **Natural-Language Eval (`eval_suite.py`, `N=30`)** | - | - | **`96.7%` Hit@1 · `100.0%` Hit@5** | **`0.9833` MRR@10** · `16/16` tools PASS |
| **Security Acronyms (`N=12`, `IMDS` P@10)** | `0.40` | `0.90` | **`1.00` (`1.0000` MRR / P@10)** | Full `1.00` precision across all 12 acronyms |
| **4-Scope Int8 Vector RAM (`74,840 × 384d`)** | `143.7 MB` | `143.7 MB` | **`29.04 MB` (`avx2` C99 SIMD)** | **`5.0x`** RAM cut · **`3.81 ms`** dense score |
| **Constrained JSON Logit Mask Overhead (151K Vocab)** | `50.45 ms/tok` | `50.45 ms/tok` | **`0.115 ms/tok` (`13.47 tok/s`)** | **`439.5x`** faster (`_FastJsonTokenTable`) |
| **Adversarial Prompt-Injection Red-Team (`eval_suite.py`)** | - | - | **`30/30` defended (`0.0%` breakout)** | Nonce fencing + bidi scrub + tool isolation |
| **`data_version()` / `get_graph()` / `semantic_map()` Warm p50** | `21.1 / 23.0 / 13.2 ms` | `0.016 / 0.020 / 0.053 ms` | **`0.014 / 0.018 / 0.049 ms`** | Zero cache thrashing on operational writes |

### Bare-Metal ASMIE, `ARAG v1` & Corpus Throughput

| Subsystem / Operation | Verified Measurement | Configuration / Scope |
| :--- | ---: | :--- |
| **ASMIE `v0.4.0` Prefill / Decode** | **`33.44 tok/s`** / **`11.61 tok/s`** | `Qwen2.5-Coder-3B Q4_0`, `threads=6`, `kv_dtype="i8"`, `46.5 MiB` 2K arena (`0.019 s` mmap) |
| **Radix Prefix Cache (`ASPX`)** | **`89.8x`** restore · **`22.0x`** TTFT | `10,537.7 ms → 117.28 ms` restore (`8.22 MiB` blob); `19.68 s → 0.895 s` TTFT |
| **Hot-Swap `.asml` LoRA** | **`1.32 us/op`** (`379K swaps/s`) | Python `ctypes` `attach/detach` cycle (`0.34 us/swap` native C, SHA-256 verified) |
| **Constrained ENUM / JSON FSM** | **`6/6` (100%)** · **`2/2` (100%)** | 18-class `AsmieGrammar.enum` (`915-1,809 ms`) + strict RFC 8259 JSON extraction |
| **ONNX INT8 Embedders (80 triplets)** | **`98.8%`** acc · **`3.67 ms/q`** | `all-MiniLM-L6-v2` (`221.4/s` short, `0.00078` Int8 err) vs `bge-small` (`7.55 ms/q`, `98.8%`) |
| **Zero-Copy `ARAG v1` Vector Search** | **`2.04 ms`** Rust · **`3.43 ms`** C99 · **`7.98 ms`** Go · **`14.47 ms`** Node | `15,316 × 384d` Int8 cosine top-K (**`7.51M vec/s`** Rust, `4.47M vec/s` C99), bit-identical across all 4 runtimes |
| **Verification Suite & Total Footprint** | **`92/92` pytest + `38/38` Vitest + `0` `axe-core` AA violations** · **`~2.8 GiB`** disk | `24/24` manifest parity · `50/50` Action SHA pins · `0` Bandit issues · `0` external requests · `0.00%` trainset leak (`61,572` recs) · `532/532` pack SHA-256 · `30/30` red-team · `6/6` live LLM eval · `0` em-dashes |

---

## Exhaustive Examples Matrix

Boresight ships **65 runnable examples, IDE MCP configs, protocol & tool-calling clients, reusable GitHub Action workflow, scanner & ecosystem bridges, and polyglot consumers across 10 folders** (`examples/01_` through `examples/10_`). Run the entire deterministic offline suite in one command:

```bash
make test-examples
# Or directly (supports optional --with-server and --with-llm flags):
bash examples/run_all_smoke.sh
```

| Track | Files | What It Covers | Entrypoint |
| :--- | :---: | :--- | :--- |
| **`01_quickstart_bootstrap`** | `4` | 1-command bootstrap, 5-gate air-gap proof, 60s Python SDK + optional `--with-llm` tour | [`examples/01_quickstart_bootstrap/README.md`](examples/01_quickstart_bootstrap/README.md) |
| **`02_python_sdk`** | `9` | Recon dossier, RRF & 11-source search, similar/dup/bypass chains, CVE stack audit, purple-team brief, private notes, CI SARIF gate | [`examples/02_python_sdk/README.md`](examples/02_python_sdk/README.md) |
| **`03_cli_workflows`** | `5` | Target hunt dossier, 7-section Red/Blue Markdown brief, 5 `jq`/JSONL pipelines, air-gapped sync & pack template | [`examples/03_cli_workflows/README.md`](examples/03_cli_workflows/README.md) |
| **`04_mcp_clients`** | `10` | Drop-in JSON configs for Claude Code, Claude Desktop, Cursor, Antigravity, Windsurf, Zed + generator + Stdio/HTTP clients | [`examples/04_mcp_clients/README.md`](examples/04_mcp_clients/README.md) |
| **`05_openai_and_rest`** | `6` | OpenAI `/v1/chat/completions` & `/v1/embeddings`, SSE `/ask`, ReAct `/agent/run` + HMAC chain, `/triage`, 11-recipe `curl` cheatsheet | [`examples/05_openai_and_rest/README.md`](examples/05_openai_and_rest/README.md) |
| **`06_agent_frameworks`** | `4` | Self-contained ASMIE ReAct agent, 16-tool adapters (OpenAI / LangChain / CrewAI / AutoGen), Red vs Blue tabletop | [`examples/06_agent_frameworks/README.md`](examples/06_agent_frameworks/README.md) |
| **`07_portable_360_embed`** | `7` | Zero-dep ISO C99, Go 1.27, and Node.js 25 (`node:sqlite`) `ARAG v1` consumers + offline analytics + single-file air-gap transfer | [`examples/07_portable_360_embed/README.md`](examples/07_portable_360_embed/README.md) |
| **`08_trainset_and_lora`** | `5` | `61,572`-record SHA-256 & 0-leak audit, Axolotl/Unsloth/TRL/HF config generator, embedder fine-tuning, live `.asml` LoRA hot-swap | [`examples/08_trainset_and_lora/README.md`](examples/08_trainset_and_lora/README.md) |
| **`09_bare_metal_asmie`** | `4` | Direct `libasmie.so` + `ASPX` prefix cache benchmark, RFC 8259 JSON & 18-class ENUM FSMs, MiniLM vs BGE-small INT8 ONNX benchmark | [`examples/09_bare_metal_asmie/README.md`](examples/09_bare_metal_asmie/README.md) |
| **`10_broad_compatibility`** | `11` | Ollama `/api/*`, Anthropic `/v1/messages` + `/count_tokens`, OpenAI/Anthropic/Ollama tool calling + MCP Resources + `/hunt`/`/enrich`, pure **Rust `ARAG v1`** (`2.04 ms`), Burp/Nuclei/SARIF & schema-validated `xonoxitron` bridges, Docker/K8s/systemd audit, reusable GitHub Action workflow | [`examples/10_broad_compatibility/README.md`](examples/10_broad_compatibility/README.md) |

See the master use-case decision matrix in [`examples/README.md`](examples/README.md).

---

## Unified 7-Tool `xonoxitron` Cybersecurity Suite

All seven repositories run **100% standalone** on Day 1 (offline-capable, zero mandatory SaaS) and compose seamlessly across the full AI inference, threat-intelligence, authorized offense, build, LangSec foundry, L7 capability, and Linux eBPF containment lifecycle over open wire contracts (`xonoxitron.metamorph.prior-art.v1`, `xonoxitron.caisson.pov-seed.v1`, `IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`, `BeeShieldManifest`/`.bee`, `CaissonDeclassifierManifest/v1`, OCSF `ObservedEdgeV1`, OASIS SARIF 2.1.0, and CycloneDX 1.6). `ASMIE`, `BORESIGHT`, and `METAMORPH` operate strictly **outside** the deterministic zero-LLM Rust security TCB (`IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["ASMIE (v0.4.1, MIT) - Bare-Metal Assembly/C99 LLM Substrate (2.9KB MCU to 671B MoE, :11434 Sidecar)"]
        BS["BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Recon, Int8 Vectors & SARIF/SBOM/OCSF Enricher"]
        MM["METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research, Variant Hunting & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, N-PR Datalog SBM/v1, ProofLock, BuildTrustBundle/v1"]
        CS["CAISSON (v0.1.0, Apache-2.0) - Dual-Lineage LangSec Foundry (Jailed FTLC + Clang-WASI, .bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit, FIDES (C,I) Taint, C7 Declassifiers, <50ms Epoch Kill"]
        BH["BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Airlock Min-Cut, RAM-KEV, .bee Watchdog"]
    end

    OP["Human Quorum (Out-of-Band FIDO2 / RFC 9591 FROST IntentSeal/v1)"]

    AS -->|"Embedded libasmie Submodule (ASPX Prefix, LoRA)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    BS -.->|"Offline MCP 2025-06-18 (Pinned behind Proxy)"| CL
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    CL -.->|"Zero-Trust L7 Broker & FIDES Sandboxing"| AS
    CL -.->|"L7 Broker & FIDES Sandboxing"| MM
    MM -.->|"Authorized Purple-Team Chains & Stage H Detections"| BH

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL

    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6 + SARIF"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH

    CL -->|"16B X-Caplock-Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms EpochTree Subtree Revoke)"| CL
    BH -->|"OCSF ObservedEdgeV1 & Sanitized Reproducers"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

| Pillar | Repository | Version & License | Plane | Core Role |
| :-: | :--- | :---: | :--- | :--- |
| **0A** | ⚡ [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) | `v0.4.1` · MIT | Bare-Metal Local AI Inference Substrate | Pure multi-ISA assembly + freestanding ISO C99 LLM engine (`2.9 KB` Nano-MCU to `671B+` MoE, `2.39x` OpenBLAS, TurboQuant KV, MXFP4, DeltaNet, `.asml` LoRA, `ASPX` prefix, OpenAI/Ollama `:11434` sidecar, MCP `2025-06-18`, Linux sandbox, 6 zero-dep SDKs). Strictly outside the zero-LLM defense TCB; powers `BORESIGHT` submodule & air-gapped `METAMORPH`. |
| **0B** | 🎯 [**`xonoxitron/boresight`**](https://github.com/xonoxitron/boresight) *(this repository)* | `v0.6.0` · MIT | Offline Threat-Intel, Recon & Enrich Plane | 100% local offline threat-intel, recon, Int8 vector retrieval & SARIF/SBOM/OCSF enricher powered natively by `ASMIE` (`15,316` H1 reports, `11` feeds, `6,354` CVEs, `1,863` KEV, `74,840` Int8 `ARAG v1` vectors, MCP `2025-06-18`, KEV/CTI/PoV seed & `xonoxitron.metamorph.prior-art.v1` exporter). |
| **0C** | 🦋 [**`xonoxitron/metamorph`**](https://github.com/xonoxitron/metamorph) | `v3.2.0` · Apache-2.0 | Autonomous Zero-Day Research & PoV Factory | 9-stage differential vulnerability-research, variant-hunting & authorized red/purple-team PoV factory (`M->H`, 16 fail-closed gates, 33 playbooks + `index.json`, PoC quarantine/lint, CVE 5.1 / CVSS 4.0 dossiers, 47-kind agent-trap bypass, multi-agent swarm) consuming air-gapped `ASMIE` (`:11434`) & `BORESIGHT` prior-art. Strictly outside the zero-LLM defense TCB (`NO_AI_AUTHORED_SPECS`). |
| **1** | 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | `v0.4.0` · Apache-2.0 | Pre-Deploy Build, Supply-Chain & Merge Control Plane | Pure Rust (`0` runtime LLMs): hermetic TR39/MCP `context.lock`, cumulative $N$-PR Flat-CSR Datalog `SBM/v1` ledger, Gate 3 `NO_AI_AUTHORED_SPECS` `ProofLock`, RFC 9591 FROST `IntentSeal/v1`, deterministic CycloneDX 1.6 SBOM, and signed EU CRA 2027 `BuildTrustBundle/v1`. |
| **2** | 🧱 [**`xonoxitron/caisson`**](https://github.com/xonoxitron/caisson) | `v0.1.0` · Apache-2.0 | Out-of-Band LangSec `.bee` & C7 Declassifier Foundry | Out-of-band split-plane dual-lineage foundry (jailed `ftlc-caisson` + `--facts` certifier + 200-mutant PoV + outer Clang ASan/WASI MVP + `wasmparser` + FROST `IntentSeal/v1`) compiling signed `BULKHEAD` `EnvoyWasm` `.bee` shields and `CAPLOCK` C7 zero-import WASI declassifiers. |
| **3** | 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | `v0.4.0` · Apache-2.0 | Cross-OS L7 Capability, `FIDES` `(C,I)` Taint & Broker | Pure Rust (`0` runtime LLMs, `0` kernel drivers): `0.28 us` offline Biscuit tokens, single/batch `EBDP/v1`, `54 ns` `FIDES` `(C,I)` dynamic taint gate + pinned C7 declassifiers, `32 ns` wait-free epoch revocation + gossip sync, `5.67 GB/s` `CHeaT` tripwires, `140 ns` GCRA velocity breaker, hash-chained OCSF audit ledger, and keyless LLM/MCP broker. |
| **4** | ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | `v0.4.0` · Apache-2.0 | Linux eBPF CO-RE Sensing, Min-Cut, RAM-KEV & Forensics | Pure Rust + static eBPF CO-RE (`0` runtime LLMs, `0` Ring-0 kmods): 64B `CausalEdge` flight recorder (`48B` peak stack), `5-283 us` Airlock Dinic min-cut + Split-Isolation, `22 ms` cached ELF RAM-KEV, JIT-LLM malware sniffer, `.bee` admission/shadow-gate/`<10 ms` watchdog, `10.1M/s` SIEM compression, and `<24h` atomic EU CRA forensics. |

Related companion projects by [`@xonoxitron`](https://github.com/xonoxitron): [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) · [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel)

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Complete system architecture, Retrieval v4, ASMIE `v0.4.0` calibration, 5 consumption surfaces, ingestion & FTS5 rules |
| [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) | Complete REST v1, Command Deck, 16-tool + 5-resource MCP, OpenAI/Ollama/Anthropic wire formats, probes (`/healthz`, `/readyz`, `/metrics`), and Python SDK reference |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Formal STRIDE threat model, Mermaid trust-boundary diagram, nonce prompt-injection fencing, `.receipt_key` rotation, scoped tokens & TLS reverse-proxy hardening |
| [`docs/AIRGAPPED_OPERATIONS.md`](docs/AIRGAPPED_OPERATIONS.md) | Two-zone sneaker-net runbook: wheelhouse, verified models, Portable Pack transfer, UID `65532` read-only mounts + `BORESIGHT_STATE_DB`, systemd & K8s |
| [`docs/LORA_COOKBOOK.md`](docs/LORA_COOKBOOK.md) | End-to-end 61.6K trainset -> assistant-only SFT/QLoRA + DPO -> cryptographic `.asml` export, held-out `test` eval & SHA-256 pinned hot-swap |
| [`docs/UPGRADING.md`](docs/UPGRADING.md) | `v0.3.x / v0.4.0 -> v0.5.0` migration guide: 52 SQLite indexes, `BORESIGHT_STATE_DB`, fail-closed `BORESIGHT_API_TOKENS`, Receipt Ledger v3, 8 model profiles, and Windows native vs WSL2 |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | Cross-platform diagnostics (macOS Gatekeeper/NEON, Windows MinGW/MSVC, Docker UID 65532 WAL locks, Cloudflare pacing, HTTP `503`/`413`/`429`, Playwright UI) |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Empirical hardware benchmarks: Retrieval before-vs-after tables, `13.5x-1,318x` SQL speedups, ASMIE Q4_0, `ASPX`, `.asml` LoRA, ONNX INT8, Rust/C99/Go/Node `ARAG v1`, disk/RAM |
| [`docs/VERIFICATION.md`](docs/VERIFICATION.md) | Independent `v0.5.0` end-to-end verification (`92/92` pytest, `38/38` Vitest, `0` `axe-core` WCAG AA violations, `5/5` + `6/6` live LLM eval suites, `30/30` red-team, `46/46` smoke, `0` Bandit issues) |
| [`docs/BRANDING.md`](docs/BRANDING.md) · [`docs/BRAND_AND_SEO.md`](docs/BRAND_AND_SEO.md) | Brand identity, optical reticle spec, Dark Obsidian & Light Archival Vellum tokens, asset inventory, GitHub SEO & launch kit |
| [`docs/schemas/metamorph.prior-art.v1.json`](docs/schemas/metamorph.prior-art.v1.json) | Versioned JSON Schemas (`v1`) for `metamorph`, `bounty-report-studio`, `ebpf-sentinel`, `bulkhead`, `ironforge`, and `caisson` ecosystem bridges |
| [`examples/README.md`](examples/README.md) · [`examples/run_all_smoke.sh`](examples/run_all_smoke.sh) | Interactive decision matrix for all 65 example files across 10 tracks and 1-command portable offline smoke runner |
| [`AGENTS.md`](AGENTS.md) · [`llms.txt`](llms.txt) · [`skills/boresight/SKILL.md`](skills/boresight/SKILL.md) | Machine-readable engineering contract, compact LLM index, and `npx skills add` Agent Skill |
| [`db/schema.sql`](db/schema.sql) | Canonical SQLite WAL schema, performance indexes, 6× FTS5 external-content triggers, Int8 vector tables, and HMAC receipt ledger |
| [`deploy/Dockerfile`](deploy/Dockerfile) · [`deploy/docker-compose.yml`](deploy/docker-compose.yml) · [`deploy/k8s-deployment.yaml`](deploy/k8s-deployment.yaml) | Hardened multi-stage non-root (`65532:65532`) container, `internal: true` Compose, zero-egress Kubernetes & `IPAddressDeny=any` systemd units |
| [`action.yml`](action.yml) · [`packaging/homebrew/boresight.rb`](packaging/homebrew/boresight.rb) · [`flake.nix`](flake.nix) | Reusable offline SARIF GitHub Action, Homebrew formula, Nix flake, and [`scripts/install.sh`](scripts/install.sh) / [`scripts/install.ps1`](scripts/install.ps1) installers |
| [`SECURITY.md`](SECURITY.md) · [`DISCLAIMER.md`](DISCLAIMER.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) | Threat model, authorized-use terms, contributor gates, and [`CHANGELOG.md`](CHANGELOG.md) |

---

## Keywords

offensive security · bug bounty · hackerone · vulnerability research · threat intelligence · radial vulnerability atlas · CVE · CISA KEV · FIRST EPSS · nuclei · MITRE ATT&CK · MITRE CWE · MITRE CAPEC · OWASP CheatSheets · OWASP WSTG · PayloadsAllTheThings · HackTricks · Exploit-DB · GTFOBins · LOLBAS · SigmaHQ · local LLM · offline-first · zero-cloud · hybrid RAG · Int8 vector search · ARAG v1 · SQLite FTS5 · BM25 RRF · MCP server · Model Context Protocol · Agent Skills · OpenAI-compatible API · bare-metal inference · ASMIE · assembly · AVX2 · LoRA hot-swap · ASPX prefix cache · constrained JSON decoding · purple team · red team · AppSec · air-gapped security intelligence

---

## Attribution, License & Responsible Use

Corpus feeds originate from publicly disclosed HackerOne reports (`reddelexc/hackerone-reports` + public `hackerone.com/reports/<id>.json`), **PayloadsAllTheThings** (MIT), **ProjectDiscovery Nuclei Templates** (MIT) & **Chaos**, **CISA KEV**, **FIRST EPSS**, **Exploit-DB**, **HackTricks**, **OWASP Cheat Sheet Series**, **OWASP WSTG**, **MITRE ATT&CK / CWE / CAPEC**, **GTFOBins**, **SigmaHQ**, and **LOLBAS**.

Contributions follow [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md), and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Report security vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

**Boresight** is released under the **[MIT License](LICENSE)**. Authorized targets only; see [`DISCLAIMER.md`](DISCLAIMER.md).
