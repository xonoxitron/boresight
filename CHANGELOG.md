# Changelog

All notable changes to **Boresight** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
- **4-Lens Radial Atlas & Analyst Workbench (`frontend/`)**: Offline-first Vite + React 19 + TypeScript SPA featuring high-DPI Canvas + SVG Radial Atlas (`Vulnerabilities`, `Programs`, `CVEs`, `Attack Chains`), embedded Local AI Analyst Workbench (SSE streaming + live HMAC receipt pills), Pre-Report Triage Instrument, 11-Source Knowledge & Payloads Library, Private Notes (`custom_docs`), and Bare-Metal System Console — self-hosted `Recursive` variable WOFF2 fonts, zero external network requests, and sanitized Markdown rendering.
- **Dual MCP Servers (`api/mcp.py`)**: Stdio (`boresight mcp-stdio --readonly`) and Streamable HTTP (`POST /api/mcp`) JSON-RPC 2.0 servers exposing 14 read-only `boresight_*` tools (with transparent `hexbrain_*` aliases), prompts (`hunt_program`, `check_finding`), strict `Origin` validation, and HMAC receipts.
- **OpenAI-Compatible (`/v1/*`), REST v1 (`/api/v1/*`) & CLI (`cli.py`)**: Drop-in `/v1/models`, `/v1/chat/completions` (SSE + sync), `/v1/embeddings`, full OpenAPI 3.1 REST surface, and `boresight` CLI (`serve`, `mcp-stdio`, `search`, `ask`, `triage`, `add-doc`, `doctor`, `pack`).
- **In-Process Python SDK (`sdk.py`) & 360° Portable Pack (`pipeline/pack_exporter.py`)**: Zero-server `BoresightKB` SDK and SHA-256 verified standalone packs (`DELETE`-mode `VACUUM`'d `boresight.db`, `jsonl/*.jsonl.gz`, raw Int8 matrices, and 64B-aligned zero-copy `ARAG v1` `vectors/asmie_rag_v1.bin` compatible with C99/Go/Node/ASMIE).
- **5-Track Leakage-Free ML Trainset & PEFT-to-`.asml` Pipeline (`pipeline/trainset_builder.py`, `pipeline/lora_guide.py`)**: Union-Find duplicate-cluster grouped splits (`60,380` records across `sft_chat`, `tool_use_sft`, `embedding_triplets`, `cpt_corpus`, `dpo_pairs`) with SHA-256 manifest, dataset card, and reproducible PEFT-to-ASMIE `.asml` LoRA conversion.

#### Examples, Deployment, CI/CD & Production Governance
- **9 End-to-End Example Suites (`examples/01_*`–`09_*`)**: 54 runnable examples spanning quickstart bootstrap, Python SDK, CLI pipelines, 6 IDE MCP client templates, OpenAI/REST/SSE clients, agent framework adapters (LangChain/CrewAI/AutoGen), zero-dep C99/Go/Node 25 `ARAG v1` readers, 5-track trainsets + live `.asml` LoRA hot-swap, and direct ASMIE v0.4.0 `ASPX`/grammar/embedder benchmarks.
- **Repository Infrastructure & Deployment**: Root `Makefile`, `deploy/` multi-stage hardened Dockerfile / Docker Compose / systemd units, `.github/` CI & Security workflows, `scripts/check_repo.py` quality gate, `AGENTS.md`, `llms.txt`, `skills/boresight/SKILL.md`, `SECURITY.md`, and `DISCLAIMER.md`.
