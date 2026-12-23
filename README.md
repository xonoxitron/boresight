<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/boresight-banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/boresight-banner-light.svg">
  <img alt="Boresight: 100% Local Offensive-Security Intelligence Engine powered by ASMIE" src="assets/boresight-banner-dark.svg" width="100%">
</picture>

<br/><br/>

[![CI](https://img.shields.io/github/actions/workflow/status/xonoxitron/boresight/ci.yml?branch=main&style=flat-square&label=CI&labelColor=171612&color=201E18)](https://github.com/xonoxitron/boresight/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/Version-v0.2.0-FF622E?style=flat-square&labelColor=171612)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-201E18?style=flat-square&labelColor=171612)](LICENSE)
[![Engine](https://img.shields.io/badge/Engine-ASMIE%20v0.4.0-FF622E?style=flat-square&labelColor=171612)](https://github.com/xonoxitron/asmie)
[![Corpus](https://img.shields.io/badge/Corpus-15%2C316%20H1%20%2B%2011%20Feeds-201E18?style=flat-square&labelColor=171612)](#corpus--lateral-feeds)
[![Vectors](https://img.shields.io/badge/Vectors-74%2C840%20Int8%20(ARAG%20v1)-201E18?style=flat-square&labelColor=171612)](#360-embeddability)
[![Trainset](https://img.shields.io/badge/Trainset-60%2C380%20Records-201E18?style=flat-square&labelColor=171612)](examples/08_trainset_and_lora/README.md)
[![Runtime](https://img.shields.io/badge/Runtime-100%25%20Offline%20%C2%B7%200%20Cloud-5EC98B?style=flat-square&labelColor=171612)](SECURITY.md)

<p>
  <strong>Every disclosed bug, zeroed to bare metal.</strong><br/>
  100% local, zero-cloud offensive-security intelligence engine and 5-lens optical command deck powered natively by <strong>ASMIE v0.4.0</strong> (ISO C99 + hand-tuned AVX2/NEON/RVV assembly) over <strong>15,316 HackerOne reports</strong>, <strong>11 lateral infosec feeds</strong>, <strong>6,354 CVEs</strong>, and <strong>74,840 Int8 vectors</strong>.
</p>

<p>
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="#visual-tour"><strong>Visual Tour</strong></a> ·
  <a href="#architecture"><strong>Architecture</strong></a> ·
  <a href="#built-on-asmie-v040-deep-bare-metal-correlation"><strong>ASMIE Correlation</strong></a> ·
  <a href="#corpus--lateral-feeds"><strong>Corpus &amp; Lateral Feeds</strong></a> ·
  <a href="#360-embeddability"><strong>360° Embeddability</strong></a> ·
  <a href="#empirical-benchmarks"><strong>Benchmarks</strong></a> ·
  <a href="#exhaustive-examples-matrix"><strong>Examples</strong></a> ·
  <a href="#xonoxitron-open-source-ecosystem"><strong>Ecosystem</strong></a>
</p>

</div>

---

> **Authorized Use Disclaimer.** Provided "as is", without warranty. **Any use against a system without explicit authorization is misuse** and is not endorsed, supported, or authorized by the authors. Subdomain lists and CVE version matches are **not** a statement of scope or proof of exploitability. Confirm scope against the target program's published policy, test only authorized systems in isolated or sanctioned environments, and follow coordinated disclosure. Full terms: [`DISCLAIMER.md`](DISCLAIMER.md).

---

## Why Boresight?

Security research copilots usually force a compromise: send sensitive target findings to cloud LLMs, or rely on static keyword lookup over fragmented feeds.

**Boresight** collapses the full vulnerability intelligence stack into one **100% offline, single-file SQLite + bare-metal ASMIE v0.4.0 runtime** (`295 MiB` database, `0` outbound runtime requests, `0` remote fonts, `0` OAuth walls) that runs identically as a **5-Lens Optical Command Deck**, an IDE **Stdio/HTTP MCP** server, a drop-in **OpenAI `/v1/*` + Ollama `/api/*` + Anthropic `/v1/messages`** local AI endpoint, a zero-server Python SDK, and a `372 MiB` SHA-256-verified portable pack readable directly from **Rust (`2.04 ms`), C99 (`3.43 ms`), Go (`7.98 ms`), and Node.js (`14.47 ms`)**:

| Layer | Static Lookup / Cloud Copilots | **Boresight (`v0.2.0`)** |
| :--- | :--- | :--- |
| **Local AI Reasoning & Protocols** | Cloud APIs or static SQL lookup only | Native [**ASMIE v0.4.0**](https://github.com/xonoxitron/asmie) (`Qwen2.5-Coder-3B-Instruct Q4_0`, `x86_64-avx2-fma`), **`89.8x` `ASPX` prefix restore**, **`1.32 us`** `.asml` LoRA hot-swap, RFC 8259 JSON & 18-class ENUM FSM, hash-chained **`HMAC-SHA256` tool receipts**, plus drop-in **OpenAI `/v1/*`, Ollama `/api/*`, and Anthropic `/v1/messages`** endpoints |
| **Hybrid Retrieval & Semantic Map** | Keyword-only FTS5 or external vector SaaS | **Int8 Dense Vector + SQLite FTS5 BM25 + tunable RRF (`k=60`, `alpha`)** over **`74,840`** 384d vectors (100% coverage) via offline ONNX INT8 (`all-MiniLM-L6-v2` / `bge-small-en-v1.5`), **`3.87 ms`** FTS5 / **`15.7 ms`** warm 18,972-point semantic map / **`2.04 ms`** pure Rust `ARAG v1` (`7.51M vec/s`) |
| **Corpus Fidelity** | Drops summary-only reports; single payload source | **100% of `15,316` HackerOne reports** (`12,589` HTTP 200 disclosures recovering **`2,676` summary-only write-ups**), `43,082` fence-aware passages, CVSS/CWE/duplicate-graph/`raw_json_gz`, `6,354` CVEs (`5,111` sparse Nuclei YAML, `1,863` CISA KEV, `6,351` FIRST EPSS), **plus `10,088` lateral entries across 11 infosec sources** |
| **360° Portability & Scanners** | Coupled to cloud web stacks and external CDNs | **5 consumption surfaces** over one SQLite file + **`372 MiB` (`23/23` SHA-256)** Portable Knowledge Pack including 64B-aligned zero-copy **`ARAG v1`** (`vectors/asmie_rag_v1.bin`), plus offline **Burp XML / Nuclei JSONL / SARIF 2.1.0** & `xonoxitron` bridges |
| **ML Trainsets & LoRA** | No fine-tuning or domain-adaptation pipeline | **`60,380`-record 5-track leakage-free trainset** (`sft_chat`, `tool_use_sft`, `embedding_triplets`, `cpt_corpus`, `dpo_pairs`, `0` cross-split leaks) with reproducible **PEFT -> ASMIE `.asml`** LoRA export |

---

## Visual Tour

All views render from a 100% self-hosted Vite/React/TypeScript SPA (`frontend/dist/`) with local WOFF2 `Recursive` fonts, local program logos, strict Markdown XSS/remote-image neutralization, and **0 external browser requests** (verified across all 5 Command Deck lenses and 12 SPA routes at `1440×900` and `1024×768` via headless Chrome Playwright).

<div align="center">
  <img src="assets/boresight-atlas-dark.png" alt="Boresight 5-Lens Command Deck: Semantic Map with Optical Starburst and Intelligence Rail" width="100%">
  <p><sub><strong>5-Lens Command Deck · Lens 1 Semantic Map (<code>/</code>)</strong> · High-DPI 2D PCA canvas plotting all 18,972 vectors (15,316 H1 reports + 1,793 lateral diamonds + 1,863 CISA KEV crimson rings) with live Optical Starburst neighbors and cross-linked MITRE ATT&amp;CK / OWASP / SigmaHQ Intelligence Rail.</sub></p>
</div>

<table>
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
      <sub><strong>Local Intelligence Workbench (<code>/analyst</code>)</strong> · Multi-turn ASMIE v0.4.0 ReAct agent with SSE token stream, collapsible tool calls, inline <code>#report_id</code> citations, and verified green <code>HMAC-SHA256</code> receipts.</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/boresight-library-dark.png" alt="Boresight 11-Source Knowledge & Payloads Library" width="100%"><br/>
      <sub><strong>11-Source Knowledge &amp; Payloads Library (<code>/payloads</code>)</strong> · Filterable 10,088-entry offensive/defensive library spanning Exploit-DB, HackTricks, PayloadsAllTheThings, OWASP, MITRE ATT&amp;CK/CWE/CAPEC, GTFOBins, SigmaHQ, and LOLBAS.</sub>
    </td>
  </tr>
</table>

---

## Quickstart

Clone with the pinned [`xonoxitron/asmie`](https://github.com/xonoxitron/asmie) `v0.4.0` submodule, build the native assembly engine and offline SPA, and verify health:

```bash
# 1. Clone Boresight with ASMIE v0.4.0 bare-metal submodule
git clone --recurse-submodules https://github.com/xonoxitron/boresight.git
cd boresight

# 2. Build Python 3.12 virtualenv, ASMIE v0.4.0 libasmie.so (CMake Release + CTest), and offline SPA
make setup && make asmie && make frontend

# 3. Verify bare-metal health, ISA dispatch, SQLite/FTS5 integrity, and offline readiness
make doctor
# Fast check skipping full 1.86 GiB GGUF SHA-256 hash:
.venv/bin/boresight doctor --fast
```

### Launch the 100% Local Atlas, Workbench, MCP & OpenAI Server

```bash
# Starts loopback 127.0.0.1:8787 with BORESIGHT_OFFLINE=1
make serve

# Optional: hot-swap a SHA-256-attested ASMIE v0.4.0 .asml LoRA adapter
.venv/bin/boresight serve --host 127.0.0.1 --port 8787 \
  --lora data/models/lora/boresight-sec-r16.asml
```

Open **`http://127.0.0.1:8787`** for the 5-Lens Command Deck (`/`: Semantic Map, Optical Polar, Attack Chains, Programs, CVE Risk), Local Intelligence Workbench (`/analyst`), Pre-Report Triage (`/triage`), Corpus & Private Notes (`/browse`), Defense Bypasses (`/bypasses`), 11-Source Library (`/payloads`), CVE Explorer (`/cves`), and Bare-Metal System Console (`/system`).

### Everyday CLI Workflows (`table` / `json` / `jsonl` / `md`)

```bash
# Hybrid dense Int8 + FTS5 BM25 search across reports, passages, 11 lateral feeds & CVEs
.venv/bin/boresight search "SSRF AWS metadata 169.254 bypass" --mode hybrid --limit 8
.venv/bin/boresight search "oauth redirect_uri parser" --scope sections --format jsonl

# Source-scoped queries across any of the 11 lateral infosec feeds
.venv/bin/boresight search "credential dumping lsass" --source MITRE-ATTACK --limit 5
.venv/bin/boresight search "SSRF prevention allowlist" --source OWASP-CheatSheets --limit 5
.venv/bin/boresight search "sudo python shell escape" --source GTFOBins --limit 5

# Ask the local ASMIE v0.4.0 security analyst (grounded with inline #report_id citations)
.venv/bin/boresight ask "How have researchers bypassed Shopify SSRF or webhook filters?" --program Shopify

# Pre-submission bug bounty triage via ASMIE RFC 8259 JSON constrained decoding
.venv/bin/boresight triage \
  --title "SSRF in PDF export allows reading AWS IMDSv1 metadata" \
  --desc "Injecting an iframe targeting http://169.254.169.254/latest/meta-data/ renders IAM credentials in the exported PDF." \
  --program Shopify --weakness SSRF --severity high

# Index your own private Markdown pentest notes into custom_docs + Int8 vectors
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

- **Strict Runtime Offline Boundary (`BORESIGHT_OFFLINE=1` default)**: Zero outbound network sockets from `boresight serve`, `boresight mcp-stdio`, `BoresightKB`, or the web UI. External corpus refreshes happen exclusively inside explicit CLI sync commands (`scripts/boresight_ingest.py`, `make sync`).
- **Prompt-Injection & XSS Hardening**: Third-party write-ups are sanitized of raw ChatML control tokens (`<|im_start|>`, `<|im_end|>`, `<|endoftext|>`) and enclosed inside `<untrusted_report_content>` XML delimiters before entering ASMIE. The SPA renders Markdown with raw HTML disabled, `javascript:` URIs stripped, and remote `<img>` tracking pixels rewritten into safe `rel="noopener noreferrer nofollow"` links.
- **Hardened Loopback & MCP Guards**: Server binds `127.0.0.1:8787` by default (optional `BORESIGHT_API_TOKEN` accepts both `Authorization: Bearer` and `x-api-key`). `POST /api/mcp` enforces `Origin` validation (`403`), `64 KiB` body cap (`413`), max `10` JSON-RPC batch items (`400`), and `POST`-only dispatch (`405`).
- **Tamper-Evident `HMAC-SHA256` Receipts**: Every agent, MCP, triage, and tool invocation emits a hash-chained `HMAC-SHA256` receipt (`chain_valid=true`, flipping on 1-byte mutation) signed with a local `0600` key (`data/.receipt_key`).

Full specification: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`db/schema.sql`](db/schema.sql) · [`SECURITY.md`](SECURITY.md).

---

## Built on ASMIE v0.4.0: Deep Bare-Metal Correlation

Boresight tracks [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) (`v0.4.0`, commit `8bf2c1b`) directly as a git submodule (`git clone --recurse-submodules https://github.com/xonoxitron/boresight.git`) and wires all five bare-metal frontier subsystems end-to-end:

| # | ASMIE `v0.4.0` Pillar | Boresight Integration | Verified Hardware Result |
| :-: | :--- | :--- | :--- |
| **1** | **Bare-Metal `libasmie.so` (`AVX2/NEON/RVV`)** | Chained `ASMIE_0.1..0.4` ABI (`525 KB` `.so`, `114` exported symbols, `x86_64-avx2-fma`), `Qwen2.5-Coder-3B-Instruct Q4_0` (tiled prefill GEMM + fused SwiGLU), `threads=6`, `kv_dtype="i8"`, mandatory HF Rust `tokenizers` (`0.64 ms` vs C linear scan `4,764 ms`) + `ctx.generate_tokens()` | **`0.019 s`** `mmap` load · **`33.44 tok/s`** prefill · **`11.61 tok/s`** decode (`10.2-13.95 tok/s` live SSE) · **`46.5 MiB`** 2K arena |
| **2** | **`ARAG v1` Zero-Copy Vectors (`local_rag.c`)** | `vectors/asmie_rag_v1.bin` (`29.9 MB`, `74,840` 384d symmetric Int8 vectors + scales + L2 norms + trailing 32B SHA-256, 64B-aligned) matching `asmie/examples/19_local_rag_hybrid_search/local_rag.c` | Rust **`2.04 ms`** (`7.51M vec/s`) · C99 **`3.43 ms`** · Go **`7.98 ms`** · Node 25 **`14.47 ms`** · max cos err **`0.00075`** |
| **3** | **Hot-Swap `.asml` LoRA** | 5-track `60,380`-record trainset → PEFT → `asmie/tools/convert_to_asmie.py --export-lora --sha256` → `boresight serve --lora adapter.asml` (`BORESIGHT_LORA_SHA256` pinned) | **`1.32 us/op`** (`379,017 swaps/s` Python `ctypes`) · **`0.34 us/swap`** native C · `0` base copies |
| **4** | **CRC32 `ASPX` Radix Prefix Cache** | Static analyst/ReAct system + tool-schema prompts prefilled once via `ctx.prefix_save()` and restored across turns via `ctx.prefix_restore()` | **`89.8x`** faster prefix restore (`10,537.7 ms → 117.28 ms`) · **`22.0x`** TTFT speedup (`19.68 s → 0.895 s`) · **`74.6x`** on 32-tok prompt |
| **5** | **Zero-Malloc JSON / ENUM FSM & Crypto Hygiene** | RFC 8259 `AsmieGrammar.json()` for `/triage` & ReAct tool calls, `AsmieGrammar.enum(CLASS_ORDER)` for 18-class taxonomy, optional `BORESIGHT_TURBOQUANT=1` (3-bit FWHT KV), `ASMIE_CTX_FLAG_ZEROIZE_ON_FREE`, and `HMAC-SHA256` receipts | **`2/2`** 100% valid JSON extraction · **`6/6`** exact 18-class ground-truth match (`915-1,809 ms`) · tamper-evident receipt chain |

---

## Corpus & Lateral Feeds

All corpus tables, 6× FTS5 indexes, `74,840` Int8 vectors, `60,380` trainset records, and `372 MiB` portable pack checksums are locally built and verified (`PRAGMA integrity_check = ok`, `0` FK violations, `6/6` FTS5 `ok`).

### Primary Offensive Corpus (`data/boresight.db` · `295 MiB` WAL)

| Domain | Verified Scale | Key Coverage Details |
| :--- | ---: | :--- |
| **HackerOne Reports** | **`15,316 / 15,316`** (`100%`) | `12,589` HTTP 200 disclosures (`9,913` body + `3,825` summary, recovering **`2,676` summary-only write-ups**), `2,727` terminal 404/410, `430` programs, **`$4,975,146.52`** recorded bounties, `3,312` CVSS scores, `13,405` CWE IDs, `11,321` H1 weakness IDs, `255` duplicate-graph links, `12,589` `raw_json_gz` |
| **Write-Up Passages** | **`43,082`** | Fence-aware Markdown passages (`38,503` `origin='body'` + `4,579` `origin='summary'`) across `12,257` reports |
| **Defense Bypasses** | **`2,194` tags · `143` refs** | `1,700` bypass reports across 18 protection categories (`waf`, `csp`, `ssrf`, `2fa`, `fix`, ...) + `143` earlier-fix regression chains |
| **CVEs & Nuclei Checks** | **`6,354` CVEs · `433,428` map** | `5,111` sparse 7-dir Nuclei YAML templates (`13 MiB` vs 814 MiB), `1,863` CISA KEV (`620` KEV + check), `6,351` FIRST EPSS scores across 29 years |
| **Chaos Attack Surface** | **`2,006,593` subdomains** | `169` HackerOne programs (`data/subdomains/*.txt.gz`, `9.53 MiB`) + `340` local program logos (`data/logos/`) |
| **Dense Int8 Vectors** | **`74,840`** (`100%`, `0` orphans) | `15,316` reports + `43,082` sections + `10,088` techniques + `6,354` CVEs (`all-MiniLM-L6-v2` INT8, 384d) |
| **5-Track ML Trainset** | **`60,380` records** (`111 MiB`) | `sft_chat` (`17,029`), `tool_use_sft` (`1,950`), `embedding_triplets` (`11,439`), `cpt_corpus` (`27,472`), `dpo_pairs` (`2,490`) · `0` cross-split leaks |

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
make pipeline        # Incremental ONNX INT8 embeddings -> 5-track 60K trainset -> 372 MiB portable pack
```

---

## 360° Embeddability

Embed the exact same SQLite + Int8 vector knowledge base across **5 consumption surfaces** with zero cloud lock-in:

### 1. In-Process Python SDK (`BoresightKB` · Zero Server)

```python
from boresight.sdk import BoresightKB

with BoresightKB("data/boresight.db", readonly=True) as kb:
    hits = kb.hybrid_search(
        "bypass SSRF IPv4 allowlist via 302 redirect or DNS rebinding",
        scope="all", mode="hybrid", rrf_k=60, alpha=0.55, limit=8,
    )
    owasp = kb.hybrid_search("SSRF prevention allowlist", scope="techniques", source="OWASP-CheatSheets", limit=5)
    attack = kb.find_payloads(need="kerberoasting", source="MITRE-ATTACK", limit=5)
    neighbors = kb.similar_reports(341876, limit=5)
    plan = kb.plan_tests("webhook URL configuration", program="GitLab")
    bypasses = kb.find_bypasses(protection="ssrf", blocked_by="localhost allowlist")
    cves = kb.find_cves(["apache 2.4.49", "grafana 8.3.0"])
```

### 2. Dual MCP Servers (Stdio + Streamable HTTP) & Agent Skill

Install Boresight directly into Claude Code, Codex, Cursor, Antigravity, Windsurf, or Hermes as an Agent Skill:

```bash
npx skills add xonoxitron/boresight
```

Or generate validated Stdio/HTTP MCP configs for all 6 IDEs in one command (`make mcp-config` or `./examples/04_mcp_clients/bootstrap_mcp.sh --client all --out-dir /tmp/boresight-mcp --test`):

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

Both Stdio (`boresight mcp-stdio`) and Streamable HTTP (`POST http://127.0.0.1:8787/api/mcp`) expose all **14 read-only `boresight_*` tools** (plus `hexbrain_*` aliases), 2 built-in workflow prompts (`hunt_program`, `check_finding`), and tamper-evident `HMAC-SHA256` receipts.

### 3. Drop-In AI Protocol APIs (OpenAI `/v1/*`, Ollama `/api/*`, Anthropic `/v1/messages`) & REST v1

Point any OpenAI SDK, Ollama client (Open WebUI, Continue.dev, Aider, Obsidian Copilot, LangChain `ChatOllama`, LlamaIndex), or Anthropic SDK directly at loopback `http://127.0.0.1:8787`:

```bash
# 1. OpenAI-compatible chat & 384d embeddings
export OPENAI_BASE_URL="http://127.0.0.1:8787/v1"
export OPENAI_API_KEY="local-offline"
curl -s http://127.0.0.1:8787/v1/chat/completions -H "Content-Type: application/json" \
  -d '{"model":"boresight-analyst","messages":[{"role":"user","content":"Top SSRF bypass vectors backed by H1 reports."}],"stream":false}'

# 2. Ollama-compatible catalog, embeddings & RAG chat (/api/tags, /api/show, /api/embed, /api/generate, /api/chat)
export OLLAMA_BASE_URL="http://127.0.0.1:8787"
curl -s http://127.0.0.1:8787/api/tags | jq '.models[].name'
curl -s http://127.0.0.1:8787/api/embed -H "Content-Type: application/json" \
  -d '{"model":"all-minilm-l6-v2:int8","input":"OAuth redirect_uri parser differential"}'

# 3. Anthropic Messages API (/v1/messages, blocking JSON + 6-event SSE)
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787"
export ANTHROPIC_API_KEY="local-offline"
curl -s http://127.0.0.1:8787/v1/messages \
  -H "Content-Type: application/json" -H "x-api-key: local" -H "anthropic-version: 2023-06-01" \
  -d '{"model":"boresight-analyst","max_tokens":128,"messages":[{"role":"user","content":"How can a webhook fetcher prevent SSRF to cloud metadata?"}]}'
```

### 4. Composable CLI (`boresight`)

```bash
# Machine-readable JSONL piped into jq for CISA KEV + EPSS triage
.venv/bin/boresight search "remote code execution" --scope cves --limit 30 --format jsonl \
  | jq -r 'select(.kev == true) | [.id, .cvss, .epss, .title] | @tsv'
```

### 5. Portable Knowledge Pack (`372 MiB`) & Zero-Copy Rust / C99 / Go / Node `ARAG v1`

```bash
# Export, cryptographically verify (23/23 SHA-256 + SQLite + 6x FTS5 + ARAG v1), and import air-gapped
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

Measured 100% locally on an **Intel Core i7-8850H** (6C/12T Coffee Lake, `x86_64-avx2-fma`, 62 GiB RAM, Ubuntu 24.04.5 LTS, `BORESIGHT_OFFLINE=1`). Complete methodology, confidence metrics, and footprint breakdown live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) and [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

| Subsystem / Operation | Verified Measurement | Configuration / Scope |
| :--- | ---: | :--- |
| **ASMIE `v0.4.0` Prefill / Decode** | **`33.44 tok/s`** / **`11.61 tok/s`** | `Qwen2.5-Coder-3B Q4_0`, `threads=6`, `kv_dtype="i8"`, `46.5 MiB` 2K arena (`0.019 s` mmap) |
| **Radix Prefix Cache (`ASPX`)** | **`89.8x`** restore · **`22.0x`** TTFT | `10,537.7 ms → 117.28 ms` restore (`8.22 MiB` blob); `19.68 s → 0.895 s` TTFT |
| **Hot-Swap `.asml` LoRA** | **`1.32 us/op`** (`379K swaps/s`) | Python `ctypes` `attach/detach` cycle (`0.34 us/swap` native C, SHA-256 verified) |
| **Constrained ENUM / JSON FSM** | **`6/6` (100%)** · **`2/2` (100%)** | 18-class `AsmieGrammar.enum` (`915-1,809 ms`) + strict RFC 8259 JSON extraction |
| **ONNX INT8 Embedders (80 triplets)** | **`98.8%`** acc · **`3.67 ms/q`** | `all-MiniLM-L6-v2` (`221.4/s` short, `0.00078` Int8 err) vs `bge-small` (`7.55 ms/q`, `98.8%`) |
| **Zero-Copy `ARAG v1` Vector Search** | **`2.04 ms`** Rust · **`3.43 ms`** C99 · **`7.98 ms`** Go · **`14.47 ms`** Node | `15,316 × 384d` Int8 cosine top-K (**`7.51M vec/s`** Rust, `4.47M vec/s` C99), bit-identical across all 4 runtimes |
| **Command Deck 2D Semantic Map (`18,972` pts)** | **`15.3 ms`** warm · **`883.0 ms`** cold | Exact 2D PCA + robust `tanh` projection over `15,316` H1 + `1,793` lateral + `1,863` KEV (`674 KiB` gz) |
| **SQLite FTS5 / Lateral Hybrid / All-74K** | **`3.87 ms`** · **`34.6 ms`** · **`209.9 ms`** | `15,316` reports FTS5 · `MITRE-ATTACK` warm hybrid · all `74,840` vectors + 4 FTS5 |
| **Verification Suite & Total Footprint** | **`44/44` PASS** · **`~2.8 GiB`** disk | `0` external requests · `0` trainset leaks across `60,380` records · `23/23` pack SHA-256 · `0` em-dashes |

---

## Exhaustive Examples Matrix

Boresight ships **63 runnable examples, IDE MCP configs, protocol clients, scanner & ecosystem bridges, and polyglot consumers across 10 folders** (`examples/01_` through `examples/10_`). Run the entire deterministic offline suite in one command:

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
| **`06_agent_frameworks`** | `4` | Self-contained ASMIE ReAct agent, 14-tool adapters (OpenAI / LangChain / CrewAI / AutoGen), Red vs Blue tabletop | [`examples/06_agent_frameworks/README.md`](examples/06_agent_frameworks/README.md) |
| **`07_portable_360_embed`** | `7` | Zero-dep ISO C99, Go 1.27, and Node.js 25 (`node:sqlite`) `ARAG v1` consumers + offline analytics + single-file air-gap transfer | [`examples/07_portable_360_embed/README.md`](examples/07_portable_360_embed/README.md) |
| **`08_trainset_and_lora`** | `5` | `60,380`-record SHA-256 & 0-leak audit, Axolotl/Unsloth/TRL/HF config generator, embedder fine-tuning, live `.asml` LoRA hot-swap | [`examples/08_trainset_and_lora/README.md`](examples/08_trainset_and_lora/README.md) |
| **`09_bare_metal_asmie`** | `4` | Direct `libasmie.so` + `ASPX` prefix cache benchmark, RFC 8259 JSON & 18-class ENUM FSMs, MiniLM vs BGE-small INT8 ONNX benchmark | [`examples/09_bare_metal_asmie/README.md`](examples/09_bare_metal_asmie/README.md) |
| **`10_broad_compatibility`** | `9` | Ollama `/api/*` & Anthropic `/v1/messages` clients, pure **Rust `ARAG v1`** (`2.04 ms`), Burp/Nuclei/SARIF bridge, `xonoxitron` ecosystem bridge, Docker/systemd audit | [`examples/10_broad_compatibility/README.md`](examples/10_broad_compatibility/README.md) |

See the master use-case decision matrix in [`examples/README.md`](examples/README.md).

---

## `xonoxitron` Open-Source Ecosystem

Boresight sits at the center of an interoperable local-first security and bare-metal AI stack:

| Repository | Role | License | How It Connects to Boresight |
| :--- | :--- | :---: | :--- |
| [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) | Bare-metal pure-assembly LLM inference engine (`v0.4.0`, `2.9 KB` MCU → `671B` MoE) | MIT | **Powers Boresight's local reasoning**: `libasmie.so` (`AVX2/NEON/RVV`), `ASPX` prefix cache, `.asml` LoRA hot-swap, JSON/ENUM FSMs, and `ARAG v1` vector convention |
| [**`xonoxitron/boresight`**](https://github.com/xonoxitron/boresight) | 100% local offensive-security intelligence engine & 5-lens optical command deck (`v0.2.0`) | MIT | **This repository**: offline HackerOne + 11-feed corpus, hybrid Int8 RAG, dual MCP, OpenAI/Ollama/Anthropic APIs, 60K trainsets, and portable `ARAG v1` packs |
| [**`xonoxitron/metamorph`**](https://github.com/xonoxitron/metamorph) | Zero-day metamorphosis Agent Skill & operator CLI (`v2.5.0`) | Apache-2.0 | **Upstream/peer offensive agent**: consumes Boresight via Stdio/HTTP MCP for CVE/KEV mapping, prior-art duplicate sweeps, and defense bypass lookups |
| [**`xonoxitron/bounty-report-studio`**](https://github.com/xonoxitron/bounty-report-studio) | Zero-dependency offline bug-bounty & vulnerability disclosure workbench | MIT | **Downstream disclosure companion**: turns findings validated by Boresight pre-report triage into submission-ready reports |
| [**`xonoxitron/ebpf-sentinel`**](https://github.com/xonoxitron/ebpf-sentinel) | Rust eBPF kernel telemetry & MITRE ATT&CK detection-as-code | MIT | **Defensive runtime counterpart**: complements Boresight's `MITRE-ATTACK` and `SigmaHQ` detection corpus on live Linux hosts |

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Complete system architecture, ASMIE `v0.4.0` calibration, 5 consumption surfaces, ingestion & FTS5 rules |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Empirical hardware benchmarks: ASMIE Q4_0, `ASPX`, `.asml` LoRA, ONNX INT8, Rust/C99/Go/Node `ARAG v1`, `/api/semantic-map`, SQLite/RRF, disk/RAM |
| [`docs/VERIFICATION.md`](docs/VERIFICATION.md) | Independent end-to-end verification, deep QA adversarial fuzzing, zero-leakage audit, offline Playwright browser & XSS report |
| [`docs/BRANDING.md`](docs/BRANDING.md) · [`docs/BRAND_AND_SEO.md`](docs/BRAND_AND_SEO.md) | Brand identity, optical reticle spec, dark/light color tokens, asset inventory, GitHub SEO & launch kit |
| [`examples/README.md`](examples/README.md) · [`examples/run_all_smoke.sh`](examples/run_all_smoke.sh) | Interactive decision matrix for all 63 example files across 10 tracks and 1-command offline smoke runner |
| [`AGENTS.md`](AGENTS.md) · [`llms.txt`](llms.txt) · [`skills/boresight/SKILL.md`](skills/boresight/SKILL.md) | Machine-readable engineering contract, compact LLM index, and `npx skills add` Agent Skill |
| [`db/schema.sql`](db/schema.sql) | Canonical SQLite WAL schema, 6× FTS5 external-content triggers, Int8 vector tables, and HMAC receipt ledger |
| [`deploy/Dockerfile`](deploy/Dockerfile) · [`deploy/docker-compose.yml`](deploy/docker-compose.yml) | Hardened multi-stage non-root (`65532:65532`) container & systemd production deployment (`BORESIGHT_OFFLINE=1`) |
| [`SECURITY.md`](SECURITY.md) · [`DISCLAIMER.md`](DISCLAIMER.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) | Threat model, authorized-use terms, contributor gates, and [`CHANGELOG.md`](CHANGELOG.md) |

---

## Keywords

offensive security · bug bounty · hackerone · vulnerability research · threat intelligence · radial vulnerability atlas · CVE · CISA KEV · FIRST EPSS · nuclei · MITRE ATT&CK · MITRE CWE · MITRE CAPEC · OWASP CheatSheets · OWASP WSTG · PayloadsAllTheThings · HackTricks · Exploit-DB · GTFOBins · LOLBAS · SigmaHQ · local LLM · offline-first · zero-cloud · hybrid RAG · Int8 vector search · ARAG v1 · SQLite FTS5 · BM25 RRF · MCP server · Model Context Protocol · Agent Skills · OpenAI-compatible API · bare-metal inference · ASMIE · assembly · AVX2 · LoRA hot-swap · ASPX prefix cache · constrained JSON decoding · purple team · red team · AppSec · air-gapped security intelligence

---

## Attribution, License & Responsible Use

Corpus feeds originate from publicly disclosed HackerOne reports (`reddelexc/hackerone-reports` + public `hackerone.com/reports/<id>.json`), **PayloadsAllTheThings** (MIT), **ProjectDiscovery Nuclei Templates** (MIT) & **Chaos**, **CISA KEV**, **FIRST EPSS**, **Exploit-DB**, **HackTricks**, **OWASP Cheat Sheet Series**, **OWASP WSTG**, **MITRE ATT&CK / CWE / CAPEC**, **GTFOBins**, **SigmaHQ**, and **LOLBAS**.

Contributions follow [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md), and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Report security vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

**Boresight** is released under the **[MIT License](LICENSE)**. Authorized targets only; see [`DISCLAIMER.md`](DISCLAIMER.md).
