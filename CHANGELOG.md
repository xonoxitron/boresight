# Changelog

All notable changes to **Boresight** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.3.0] - 2026-12-24 - 1-Command Onboarding, Retrieval v2, Hunt & Enrich Workflows, Tool Calling & Deep UX

### Added

#### 1-Command Fresh-Clone Onboarding & Verified Model Provisioning (`backend/boresight/models.py`, `cli.py`, `Makefile`, `deploy/`)
- **Verified Model Registry & Resumable Downloader (`models.py`)**: Added `boresight models list|verify|pull --profile {full,embedder-only,bge,all}` with official HuggingFace URLs, pinned SHA-256 digests, HTTP Range resume, atomic `.part` swap, strict hash-mismatch deletion, and zero-network `--dry-run` planning.
- **Guided 1-Command Bootstrap (`boresight init`)**: Added `boresight init [--embedder-only] [--from-pack <dir|.tar.gz|.zip>] [--seed-limit N] [--dry-run]` (`make init` / `make init-lite`), enabling a ~22 MiB `MiniLM INT8` instant start (without downloading the 1.86 GiB LLM GGUF) or a full local ASMIE v0.4.0 stack, paired with `boresight doctor --embedder-only`.
- **Safe Archive Pack Import & Readonly Serve**: Extended `boresight pack import` (`pack_exporter.py`) to accept `.tar.gz`/`.tgz`/`.zip` archives with strict zip-slip, tar-slip, and symlink rejection; added `boresight serve --readonly` (`BORESIGHT_READONLY=1`, defaulted in `deploy/Dockerfile` and `deploy/docker-compose.yml` to eliminate UID `65532:65532` WAL lock conflicts on host bind mounts); hardened `scripts/sync_corpus.sh` and `scripts/build_knowledge_pack.sh` to auto-resolve Python 3.12 (`BORESIGHT_PYTHON` -> `.venv/bin/python` -> `python3.12` -> `python3`).

#### First-Class Operator Workflows (`backend/boresight/core/workflows.py`, `api/v1.py`, `sdk.py`, `cli.py`)
- **1-Command Target Attack Dossier (`boresight hunt <target>`, `POST /api/v1/hunt`, `BoresightKB.hunt_target()`, MCP `boresight_hunt_target`)**: Synthesizes program history, payout quartiles, Chaos attack surface, high-value hosts, stack CVEs/KEV/Nuclei commands, lift-ranked test plans, playbooks, defense bypasses, and cross-linked MITRE ATT&CK / OWASP WSTG / OWASP CheatSheets / SigmaHQ frameworks into a single offline Markdown/JSON dossier with `HMAC-SHA256` receipt (plus optional `--with-llm` ASMIE executive briefing).
- **Multi-Scanner & SBOM Offline Enricher (`boresight enrich <file>`, `POST /api/v1/enrich`, `BoresightKB.enrich_findings()`, MCP `boresight_enrich_findings`)**: Parses and enriches **Nuclei JSONL, Burp Suite XML, SARIF 2.1.0, Nmap XML, and CycloneDX/SPDX SBOMs** offline with P0-KEV / P1-High / P2-Med / P3-Info prioritization, CISA KEV + FIRST EPSS + Nuclei CLI verification commands, top HackerOne precedents & empirical median bounties, defense bypasses, MITRE ATT&CK/CWE/CAPEC, OWASP fixes, and SigmaHQ detections, emitting Markdown, JSON, and enriched SARIF 2.1.0 with strict CI exit code `2` on `--fail-on` policy breach (`10 MiB` cap -> `413`; `<!DOCTYPE`/`<!ENTITY` XXE -> `400`).
- **Submission-Ready Triage Drafts & Private Notes FTS5 Search**: Extended `POST /api/v1/triage` with `finding_draft_md` and added `boresight triage ... --draft [--out FILE]`; wired FTS5 search filtering on `GET /api/v1/docs?q=<term>` with `source_path` traversal protection (`400`).

#### AI Protocol Parity: Native Tool Calling & MCP Resources (`api/openai_compat.py`, `api/anthropic_compat.py`, `api/ollama_compat.py`, `api/mcp.py`)
- **OpenAI `/v1/chat/completions`**: Added `tools`, `tool_choice`, structured `tool_calls` (`finish_reason: "tool_calls"`), `role: "tool"` continuation turns, `stop` sequences, and `stream_options.include_usage`.
- **Anthropic `/v1/messages` + `POST /v1/messages/count_tokens`**: Added `tools`, `tool_choice`, `tool_use` / `tool_result` blocks (`stop_reason: "tool_use"`), `stop_sequences`, real `input_tokens` in `message_start`, and exact local token counting via `POST /v1/messages/count_tokens`.
- **Ollama `/api/chat` & `/api/show`**: Added `tools`/`tool_calls`, `options.stop`, `options.repeat_penalty`, and `"tools"` capability advertising in `/api/show`.
- **Dual MCP (`16` Tools + `5` Resources)**: Expanded HTTP & Stdio MCP to **16 read-only tools** (`+boresight_hunt_target`, `+boresight_enrich_findings`) and implemented full `resources/list`, `resources/templates/list`, and `resources/read` across `boresight://stats`, `boresight://classes`, `boresight://report/{id}`, `boresight://cve/{id}`, and `boresight://program/{name}`.

#### Deep Frontend UX, Interactive `/enrich` Page & Light Optical Theme (`frontend/`)
- **Interactive Multi-Scanner Enricher (`/enrich`, `EnrichPage.tsx`)**: Drag-and-drop / paste UI supporting all 5 scanner/SBOM formats, 1-click sample payload loader, KPI strip (`P0 KEV`, `P1 High`, `P2 Med`, `Nuclei Ready`), sortable/filterable findings table, auto-expanded detail drawer (copyable Nuclei CLI, H1 precedents, MITRE/OWASP/SigmaHQ), and 1-click `.md` / `.json` / `.sarif` exports.
- **Bidirectional URL Deep-Linking & Global Keyboard Ergonomics**: Command Deck syncs `?lens=`, `?class=`, `?weakness=`, `?program=`, `?report=`, and `?cve=` bidirectionally (e.g., `/?lens=semantic&report=341876` restores the Optical Starburst & Intelligence Rail on load); global `F`/`/` opens Find everywhere, `?` opens the machined `ShortcutsModal`, `T` toggles theme, `Esc` dismisses overlays.
- **Light Archival Vellum Optical Theme (`#F6F4ED`) & 1-Click Exports**: Full `data-theme="light"` theme persisted in `localStorage` across every CSS module and all 5 Canvas/SVG lenses (Dark Obsidian `#11110E` remains default); 1-click Copy/Export buttons across code blocks (`Writeup.tsx`), HTTP requests (`ReportPage`), HMAC receipts (`ReceiptChip`), subdomains (`HostList`/`Surface`), Workbench transcripts (`AnalystPage`), Triage `finding_draft_md` (`TriagePage`), Program Hunt Dossiers (`ProgramPage`), and `IntelligenceRail`, plus shimmer skeletons (`Skeleton.tsx`) and calm `Embedder-Only Mode` status pill.

#### Evaluation Harness & Track 10 Tool-Calling Example (`scripts/eval_retrieval.py`, `examples/10_broad_compatibility/`)
- **Reproducible Offline Retrieval & SQL Benchmark Harness (`scripts/eval_retrieval.py`, `make eval`)**: Read-only (`readonly=True`) benchmark proving zero DB mutation while measuring SQL cold/warm latencies, Exact Security ID Hit@1, security acronyms, and held-out triplet MRR@10/Hit@1/R@10 with `--strict` SLA gating.
- **64 Verified Examples Across 10 Tracks**: Added `examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py` and expanded `examples/run_all_smoke.sh` to cover `eval_retrieval.py --quick`, CLI `hunt`/`enrich`/`--fail-on kev` (`rc=2`), and tool-calling / MCP resources under `--with-server`.

### Performance & Retrieval v2 (`core/db.py`, `core/taxonomy.py`, `engine/embeddings.py`, `db/schema.sql`, `ingest/lateral.py`)
- **13.5x-1,318x SQL & Cache Speedups**: Added 5 canonical SQLite indexes to `db/schema.sql`, rewrote `get_graph()` `surfaces` join with memoized `class_of` and literal prefilters, and replaced `data_version()` full-table scan with `PRAGMA data_version` + `meta.data_at`:
  - `get_graph()` cold: `20,487.20 ms` -> **`1,522.51 ms`** (**13.5x faster**); warm p50: `22.998 ms` -> **`0.020 ms`** (**1,150x faster**).
  - `data_version()` warm p50: `21.089 ms` -> **`0.016 ms`** (**1,318x faster**).
  - `get_program_dots("Shopify")` warm p50: `21.323 ms` -> **`0.024 ms`** (**888x faster**); `semantic_map()` warm p50: `13.195 ms` -> **`0.053 ms`** (**249x faster**).
- **Retrieval v2 Ranking & BLAS SGEMV Acceleration (`eval_retrieval.py --strict`: `0/4 FAIL` -> `4/4 PASS`)**: Added standalone & embedded exact-ID fast-path (`CVE-*`, `CWE-*`, `T\d{4}(.\d{3})?`, `CAPEC-*`, `WSTG-*`, `EDB-*`, `#report_id`), 20 security acronym expansions, cached FP32 BLAS SGEMV scoring, `AND`-first/`OR`-fallback FTS5, and calibrated global cross-scope RRF fusion:
  - **Exact Security ID Hit@1 (`9/9`)**: hybrid `1/9 (11.1%)` -> **`9/9 (100.0%)`** (`p50: 216.4 ms -> 36.1 ms`, **6.0x faster**); lexical & `quick_search` `2/9` -> **`9/9 (100.0%)`**.
  - **Security Acronyms (`N=12`, `scope='all'`)**: `semantic` MRR@10 `0.9167 -> 1.0000`, P@10 `0.7667 -> 0.9917` (**6.8x faster**); `IMDS` P@10 `0.40 -> 0.90` hybrid (`0.00 -> 0.90` semantic).
  - **Held-Out Triplets `scope='all'` (`N=100`, `seed=42`)**: hybrid MRR@10 `0.7802` -> **`0.8900`** (**+0.1098**, beating both lexical `0.8850` and semantic `0.7237`), Hit@1 `73.0% -> 87.0%`, R@10 `91.0% -> 92.0%`, p50 `405.97 -> 136.83 ms` (**3.0x faster**).
  - **Held-Out Triplets `matched-scope` (`N=100`, `seed=42`)**: hybrid MRR@10 `0.8188` -> **`0.8796`**, Hit@1 `75.0% -> 85.0%`, p50 `78.66 -> 44.91 ms`.

### Security & Hardening
- **Strict Offline Security Headers & Pure ASGI Middleware (`main.py`)**: Upgraded middleware to pure ASGI (`_SecurityHeadersMiddleware` + `_BearerAuthMiddleware`) enforcing strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
- **SSE Disconnect Cancellation, Pool Backpressure & XXE/CWE-377 Fixes**: Propagated `request.is_disconnected()` -> `cancel_event` across all 5 streaming routes so abandoned generations terminate promptly without corrupting SSE trailers; bounded `_ctx_pool.get(timeout=...)` -> clean HTTP `503`; added `_safe_xml_fromstring` XXE guard in `ingest/lateral.py` and `core/workflows.py`; replaced all 5 `/tmp/...` CWE-377 temp paths in `ingest/`; expanded `scripts/check_repo.py` to enforce exact **10-point version parity** across all repo manifests.

---

## [0.2.0] - 2026-12-23 - Original 5-Lens Command Deck, Ollama/Anthropic/Rust Compat & Deep QA

### Added

#### Original 5-Lens Precision Optical Command Deck (`frontend/src/components/deck/`, `backend/boresight/api/atlas.py`)
- **Brand-New Original Command Deck UI (`frontend/`)**: Retired the legacy `components/map/{layout,renderer}.ts` clone and replaced `/` with a 100% original Swiss optical-instrument Command Deck featuring 5 interactive lenses (`[1]`-`[5]` keyboard shortcuts), live contextual telemetry bar, zoom HUD, and collapsible 360px **Live Intelligence Rail** with cross-linked **MITRE ATT&CK / OWASP CheatSheets / SigmaHQ** tabs, top H1 reports, Nuclei CLI preview, and 1-click "Analyze in ASMIE":
  - **Lens 1 - Semantic Map (`SemanticMapLens.tsx`)**: High-DPI 2D PCA canvas plotting all `18,972` vectors (`15,316` H1 reports + `1,793` balanced lateral diamonds across 11 feeds + `1,863` CISA KEV crimson rings) with smooth robust median/IQR `tanh` projection (zero wall clamping), collision-resolved cluster beacons, and live vermilion/emerald **Optical Starburst** neighbor inspection on click.
  - **Lens 2 - Optical Polar (`OpticalPolarLens.tsx`)**: Original concentric optical reticle echoing `boresight-logo.svg` (`72`-tick azimuthal bezel, `18` class arcs, outer proportional weakness ring, 360-degree focus drill-down, collision-resolved outer callouts).
  - **Lens 3 - Attack Chains (`AttackChainsLens.tsx`)**: Draggable/zoomable co-occurrence & fix-regression bypass network with hover ego-network isolation and tabular edge weight badges.
  - **Lens 4 - Programs (`ProgramsLens.tsx`)**: Squarified Program Attack-Surface Treemap (`430` programs) sized by Reports / Total Bounty $ / Subdomains and tinted by Severity / Valid % / Top Class.
  - **Lens 5 - CVE Risk (`CveRiskLens.tsx`)**: Interactive Year x log-EPSS Risk Scatter Matrix covering all `6,354` CVEs (`1,863` KEV, `5,111` Nuclei checks) with instant `KEV Only` / `Nuclei Ready` / `EPSS >= 10%` filtering and optical lock reticle.
- **Command Deck Backend APIs (`api/atlas.py`, `engine/embeddings.py`, `core/db.py`, `sdk.py`)**:
  - `GET /api/semantic-map` (deterministic `seed=42` 2D PCA + smooth `tanh` normalization, precomputed 18-class red-to-blue lateral cross-links, RAM-cached: cold `~883 ms`, warm `15.7 ms`, `674 KiB` gz).
  - `GET /api/semantic-neighbors/{report_id}` (top H1 semantic neighbors + top 6 cross-domain lateral matches with cached `(x, y)` coordinates).
  - `GET /api/program-matrix` (`430` programs with bounties, valid rates, class breakdowns, Chaos subdomains, local logos) and `GET /api/cve-matrix` (up to `6,354` CVEs).
  - Exposed `semantic_map()`, `semantic_neighbors()`, `program_matrix()`, and `cve_matrix()` directly on `BoresightKB`.

#### Broad AI Protocol & Ecosystem Compatibility (`api/ollama_compat.py`, `api/anthropic_compat.py`, `examples/10_broad_compatibility/`)
- **Ollama-Compatible Local API (`api/ollama_compat.py`)**: Drop-in `GET /api/version`, `GET /api/tags`, `GET /api/ps`, `POST /api/show`, `POST /api/embed`, `POST /api/embeddings`, `POST /api/generate`, and `POST /api/chat` (blocking JSON + `application/x-ndjson` streaming + `format: "json"` + `options`) enabling Open WebUI, Continue.dev, Aider, Obsidian Copilot, LangChain `ChatOllama`, and LlamaIndex directly against `http://127.0.0.1:8787`.
- **Anthropic Messages API (`api/anthropic_compat.py`)**: Drop-in `POST /v1/messages` supporting `x-api-key`, `anthropic-version`, string & content-block `system`/`messages`, blocking JSON, and full 6-event Anthropic SSE streaming (`message_start` -> `content_block_start` -> `content_block_delta` -> `content_block_stop` -> `message_delta` -> `message_stop`), with automatic hybrid RAG grounding for `boresight-analyst`.
- **Track 10 Compatibility Suite (`examples/10_broad_compatibility/`, 9 new files -> 63 total across 10 tracks)**:
  - Zero-crate pure **Rust `ARAG v1` reader** (`03_rust_arag_reader/`, FIPS 180-4 SHA-256 verifier + **`2.04 ms` / `7.51M vec/s`** Int8 search, `0.000000` cosine delta vs C99/Go/Node).
  - Offline **Burp Suite XML / Nuclei JSONL / SARIF 2.1.0** enrichment bridge (`04_burp_nuclei_sarif_bridge.py`).
  - **`xonoxitron` ecosystem bridge** (`05_xonoxitron_ecosystem_bridge.py`) emitting ready-to-consume bundles for `metamorph`, `bounty-report-studio`, and `ebpf-sentinel`.
  - Ollama (`01_ollama_compat_client.py`), Anthropic (`02_anthropic_messages_client.py`), and Docker/Compose/systemd hardening validator (`06_docker_and_ci_quickstart.sh`).

### Security, Hardening & Quality Gates
- **Cross-Platform ASMIE Resolution & Auth Middleware**: Extended `_resolve_asmie_lib()` for `.so`, `.dylib`, and `.dll`; optional `BORESIGHT_API_TOKEN` accepts both `Authorization: Bearer` and `x-api-key` across `/api/*` and `/v1/*` (keeping `/api/v1/system/health` accessible).
- **Deep Edge-Case & Adversarial Hardening**: Eliminated unhandled `500`s on invalid `alpha`/`rrf_k`/bounds (`422`), enforced `403` on readonly mutations and `PermissionError` in `BoresightKB(readonly=True)`, blocked embedder model path traversal (`400`), hardened FTS5/LIKE/NULL-byte/4096-char queries, unified ChatML breakout & `<untrusted_report_content>` fencing across all 7 LLM routes, and added strict SHA-256 `.asml` tamper rejection in `AsmieRuntime.verify_lora()`.
- **Hard Zero-Em-Dash CI Gate (`scripts/check_repo.py`)**: Enforced zero `U+2014` characters across all tracked repository text files in CI alongside refreshed `v0.2.0` brand SVGs/PNGs and expanded synthetic Command Deck / Ollama / Anthropic CI checks.

---

## [0.1.0] - 2026-12-23 - Initial Flagship Release

### Added

#### Native ASMIE v0.4.0 Bare-Metal Inference & Security Runtime (`backend/boresight/engine/`)
- **Bare-Metal Local Reasoning (`asmie_runtime.py`)**: Integrated **ASMIE v0.4.0** (`libasmie.so`, `x86_64-avx2-fma` / `aarch64-neon` / `rvv` / `portable`) with `Qwen2.5-Coder-3B-Instruct Q4_0`, mandatory HF Rust `tokenizers` (`0.64 ms`), `threads=6`, `kv_dtype="i8"`, `kv_sink_len=4`, and opt-in TurboQuant 3-bit KV (`BORESIGHT_TURBOQUANT=1`).
- **Radix Prefix Cache (`ASPX`) & Hot-Swappable `.asml` LoRA**: Static system-prompt `ASPX` snapshotting delivering `22.0x-89.8x` TTFT/restore speedup, plus sub-microsecond/low-microsecond SHA-256-verified `.asml` LoRA hot-swap (`--lora`, `--lora-sha256`, `1.32 us/op`).
- **Constrained Decoding & Cryptographic Audit Trail (`agent.py`, `receipts.py`)**: Zero-malloc RFC 8259 JSON (`AsmieGrammar.json()`) and 18-class closed-set ENUM (`AsmieGrammar.enum()`) constrained decoding, `<untrusted_report_content>` prompt-injection fencing, ChatML special-token neutralization, and hash-chained `HMAC-SHA256` tool execution receipts.
- **Offline ONNX INT8 Dense Embeddings & Hybrid RRF (`embeddings.py`)**: Provisioned offline `all-MiniLM-L6-v2` (default) and `bge-small-en-v1.5` 384-dim INT8 ONNX embedders with symmetric Int8 vector storage (`74,840` vectors, 100% coverage) and tunable Reciprocal Rank Fusion (`rrf_k=60`, `alpha`) combining dense cosine similarity with SQLite FTS5 BM25.

#### Corpus Scale, Schema & 11 Complementary Lateral Infosec Sources (`db/schema.sql`, `backend/boresight/ingest/`)
- **Single-File SQLite WAL Knowledge Core (`db/schema.sql`)**: Full schema with 6 synchronized FTS5 virtual tables (`reports_fts`, `sections_fts`, `techniques_fts`, `cves_fts`, `cve_info_fts`, `custom_docs_fts`), symmetric Int8 vector tables, private `custom_docs`, `agent_sessions`, and `receipts`.
- **100% HackerOne Corpus Fidelity**: Resumable ingestion of all `15,316` HackerOne reports (`12,589` full HTTP 200 disclosures recovering `2,676` summary-only write-ups), fence-aware body+summary chunking (`43,082` passages), CVSS/CWE/weakness normalization, duplicate-graph linking (`255` edges), defense-bypass extraction (`2,194` tags / `143` fix-regression chains), sparse 7-dir Nuclei CVEs (`6,354` CVEs, `5,111` checks, `1,863` CISA KEV, `6,351` FIRST EPSS, `433,428` CVE map rows), and Chaos attack surface (`2,006,593` subdomains across `169` programs).
- **11 Lateral Infosec Sources (`10,088` Entries, `312` Topics)**: Unified ingestion and `source`-filtered retrieval across `Exploit-DB`, `HackTricks`, `PayloadsAllTheThings`, `OWASP-CheatSheets`, `MITRE-CWE`, `MITRE-ATTACK`, `OWASP-WSTG`, `MITRE-CAPEC`, `GTFOBins`, `SigmaHQ`, and `LOLBAS`.

#### 5 Zero-Cloud Consumption Surfaces (`backend/boresight/`, `frontend/`)
- **4-Lens Radial Atlas & Analyst Workbench (`frontend/`)**: Offline-first Vite + React 19 + TypeScript SPA featuring high-DPI Canvas + SVG Radial Atlas (`Vulnerabilities`, `Programs`, `CVEs`, `Attack Chains`), embedded Local AI Analyst Workbench (SSE streaming + live HMAC receipt pills), Pre-Report Triage Instrument, 11-Source Knowledge & Payloads Library, Private Notes (`custom_docs`), and Bare-Metal System Console: self-hosted `Recursive` variable WOFF2 fonts, zero external network requests, and sanitized Markdown rendering.
- **Dual MCP Servers (`api/mcp.py`)**: Stdio (`boresight mcp-stdio --readonly`) and Streamable HTTP (`POST /api/mcp`) JSON-RPC 2.0 servers exposing 14 read-only `boresight_*` tools (with transparent `hexbrain_*` aliases), prompts (`hunt_program`, `check_finding`), strict `Origin` validation, and HMAC receipts.
- **OpenAI-Compatible (`/v1/*`), REST v1 (`/api/v1/*`) & CLI (`cli.py`)**: Drop-in `/v1/models`, `/v1/chat/completions` (SSE + sync), `/v1/embeddings`, full OpenAPI 3.1 REST surface, and `boresight` CLI (`serve`, `mcp-stdio`, `search`, `ask`, `triage`, `add-doc`, `doctor`, `pack`).
- **In-Process Python SDK (`sdk.py`) & 360° Portable Pack (`pipeline/pack_exporter.py`)**: Zero-server `BoresightKB` SDK and SHA-256 verified standalone packs (`DELETE`-mode `VACUUM`'d `boresight.db`, `jsonl/*.jsonl.gz`, raw Int8 matrices, and 64B-aligned zero-copy `ARAG v1` `vectors/asmie_rag_v1.bin` compatible with C99/Go/Node/ASMIE).
- **5-Track Leakage-Free ML Trainset & PEFT-to-`.asml` Pipeline (`pipeline/trainset_builder.py`, `pipeline/lora_guide.py`)**: Union-Find duplicate-cluster grouped splits (`60,380` records across `sft_chat`, `tool_use_sft`, `embedding_triplets`, `cpt_corpus`, `dpo_pairs`) with SHA-256 manifest, dataset card, and reproducible PEFT-to-ASMIE `.asml` LoRA conversion.

#### Examples, Deployment, CI/CD & Production Governance
- **9 End-to-End Example Suites (`examples/01_*`–`09_*`)**: 54 runnable examples spanning quickstart bootstrap, Python SDK, CLI pipelines, 6 IDE MCP client templates, OpenAI/REST/SSE clients, agent framework adapters (LangChain/CrewAI/AutoGen), zero-dep C99/Go/Node 25 `ARAG v1` readers, 5-track trainsets + live `.asml` LoRA hot-swap, and direct ASMIE v0.4.0 `ASPX`/grammar/embedder benchmarks.
- **Repository Infrastructure & Deployment**: Root `Makefile`, `deploy/` multi-stage hardened Dockerfile / Docker Compose / systemd units, `.github/` CI & Security workflows, `scripts/check_repo.py` quality gate, `AGENTS.md`, `llms.txt`, `skills/boresight/SKILL.md`, `SECURITY.md`, and `DISCLAIMER.md`.
