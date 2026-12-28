# Boresight: System Architecture Blueprint (`v0.6.0`)

> **Product**: **Boresight** (formerly `cyber-asmie`): *"Every disclosed bug, zeroed to bare metal."*
> **North Star**: A strictly stronger, faster, 100% local, 360° portable & embeddable offensive-security intelligence engine and 5-lens optical command deck, powered natively by **ASMIE v0.4.0** (ISO C99 + `x86_64-avx2-fma` / `aarch64-neon` / `rvv` assembly). Zero cloud LLMs, zero OAuth, zero runtime external network calls once corpora and models are synced.

---

## 1. How Boresight Elevates Beyond Static Lookup Copilots

| Dimension | Static Lookup / Cloud Copilots | **Boresight (`v0.6.0`, 100% Local Engine)** |
|---|---|---|
| **Onboarding & Provisioning** | Complex manual weight downloads or cloud SaaS lock-in | **1-command `boresight init --embedder-only`** (~22 MiB MiniLM INT8 instant start) or `boresight init` (full verified SHA-256 ASMIE Q4_0 stack), Homebrew/Nix/POSIX/PowerShell installers, reusable GitHub Action (`action.yml`), hardened `pack import` (`PRAGMA trusted_schema = OFF`, zip-bomb/trigger/symlink rejection), and split `:ro` corpus + `BORESIGHT_STATE_DB` |
| **Reasoning & Agency** | None: static SQL/FTS5 lookup only; relies on cloud Claude/ChatGPT via MCP | Native 100% local **ASMIE v0.4.0** ReAct analyst (`Qwen2.5-Coder-3B-Instruct Q4_0`, `33.44 tok/s` prefill / `11.61 tok/s` decode, **`439.5x` faster precomputed-bitset JSON FSM `0.115 ms/tok`**, multi-turn **`_RadixPrefixCache`** + disk `.aspx`, FIFO `_ContextPool` with `50.1 ms` cancel, `1.32 us` hot-swap `.asml` LoRA slot, Linux `seccomp-bpf` + Landlock sandbox, nonce prompt-injection fencing (`30/30` red-team defended), and rotatable `HMAC-SHA256` receipt keyring) |
| **Retrieval v4, C99 SIMD & Graph** | Keyword-only SQLite FTS5 or 144 MB FP32 caches | **Retrieval v4 + Native C99 AVX2/AVX-512 VNNI/NEON Int8 SIMD Kernel (`29.04 MB` 4-scope RAM, `5.0x` cut, `3.81 ms` dense score) + `28,378` `entity_links` Graph**: **`100%` Exact-ID Hit@1 (`9/9`, `16.0 ms`)**, **`0.9675` `scope='all'` MRR@10** (`96.0%` Hit@1, `41.35 ms` p50, **`3.3x` faster** vs `v0.3.0`), **`100%` NL Hit@5 (`0.9833` MRR)**, **`1.00` Acronym P@10**, zero operational cache thrashing (`data_version()` `0.014 ms`) |
| **First-Class Workflows** | Fragmented scripts & manual triage | **`boresight hunt`**, **`boresight enrich --baseline --fail-on-new`** (Nuclei, Burp, SARIF, Nmap, SBOM, `ebpf-sentinel`, `metamorph`, `bulkhead`, `caplock` -> exit `2` CI gate), **`boresight diff`**, **`boresight triage --template h1\|bugcrowd\|intigriti\|jira\|ghsa`** (deterministic without LLM), **`boresight export`** (6 suite targets), `engagement`, `doc`, `receipts`, `session`, and `backup`/`restore` |
| **360° Portability & Protocols** | Tied to cloud web stacks, Google OAuth, Google Fonts, and remote fetches | **Single self-contained portable `.db` file** usable via **5 surfaces**: in-process Python SDK (`BoresightKB` + `AsyncBoresightKB`), **MCP `2025-06-18` (16 Tools + `outputSchema` + 5 Resources + SSE progress + sessions)**, **OpenAI `/v1/*` + Ollama `/api/*` + Anthropic `/v1/messages` with incremental streaming tool calling**, **CLI**, and **`392 MiB` (`532/532` SHA-256) Portable Pack** (`ARAG v1` readable from Rust `2.04 ms`, C99 `3.43 ms`, Go `7.98 ms`, Node `14.47 ms`) |
| **Interactive Command Deck & UX** | Static single-view lookup dial | **WCAG 2.1 AA 5-Lens Precision Optical Command Deck** (O(1) `SpatialGrid`, `Shift+Drag` lasso, `-50.9%` main bundle split, accessible Table Views, zero mobile/tablet overflow) + bidirectional URL deep-linking + `/enrich` Policy Gate & Baseline Diff + `/workspace` Engagements + `/triage` FIRST CVSS 3.1 calculator + Dark Obsidian & Light Archival Vellum themes |

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    subgraph OfflineSync["Offline Corpus, Embedding & Trainset Pipelines (CLI Only)"]
        H1["reddelexc/hackerone-reports CSV (15,316)\n+ polite resumable hackerone.com/reports/<id>.json"]
        FEEDS["11 Lateral Infosec Feeds (10,088 entries)\nCISA KEV (1,863) + FIRST EPSS (6,351)\nSparse Nuclei CVEs (7 dirs = 13 MiB)\nChaos Subdomains (2.0M) + Local Logos"]
        PIPE["corpus-pipeline:\nINT8 ONNX Embedder (all-MiniLM-L6-v2, 384d)\n5-Track Trainsets (61,572 recs, data/trainset/)\nPortable Pack + ARAG v1 Binary (data/portable/)"]
    end

    subgraph PortableCore["360° Portable Single-File Core"]
        DB[("data/boresight.db\nSQLite 3.45 WAL + 6x FTS5\n+ 74,840 Int8 Vectors (388B/vec)\n+ Custom Docs + Sessions + HMAC Receipts")]
        MODELS["data/models/\nQwen2.5-Coder-3B Q4_0 (1.86 GiB)\nHF tokenizer.json (6.8 MiB)\nall-MiniLM-L6-v2 + bge-small INT8 ONNX\nOptional .asml LoRA Adapters"]
    end

    subgraph Surfaces["360° Consumption Surfaces (100% Local · BORESIGHT_OFFLINE=1)"]
        SDK["In-Process Python SDK\n(boresight.sdk.BoresightKB · Zero Server)"]
        MCPSTDIO["Stdio MCP Server\n(boresight mcp-stdio for IDEs/Agents)"]
        SERVER["FastAPI Single-Process Server (127.0.0.1:8787)\n• Streamable HTTP MCP (/api/mcp)\n• OpenAI (/v1/*) + Ollama (/api/*) + Anthropic (/v1/messages)\n• REST Tools + OpenAPI 3.1 (/api/v1/*)\n• Native ASMIE Analyst/Ask/Triage/Semantic (/api/v1/*)\n• 5-Lens Command Deck APIs (/api/*) + Static SPA (frontend/dist/)"]
        ASMIE["libasmie.so/.dylib/.dll (ASMIE v0.4.0 via ctypes)\nx86_64-avx2-fma · threads=6 · kv_dtype=i8\nJSON/ENUM Grammar · 89.8x ASPX Prefix Cache"]
        PACK["Portable Knowledge Pack (392 MiB · 532x SHA-256)\n(.db + JSONL + Subdomains + Logos + ARAG v1)\nFor Rust/C99/Go/Node/ASMIE/DuckDB/FAISS"]
    end

    H1 --> DB
    FEEDS --> DB
    DB --> PIPE
    PIPE --> DB
    PIPE --> PACK

    DB --> SDK
    DB --> MCPSTDIO
    DB --> SERVER
    MODELS --> ASMIE
    MODELS --> SDK
    MODELS --> SERVER
    ASMIE --> SERVER
    ASMIE --> MCPSTDIO
```

### Architectural Invariants

1. **Strict Runtime Offline Boundary (`BORESIGHT_OFFLINE=1` default)**:
   - Zero outbound network calls from the HTTP/MCP server, SDK, or SPA. `get_report` reads exclusively from SQLite; fonts are self-hosted WOFF2 under `frontend/public/fonts/`; logos are served from `data/logos/`.
   - External network requests occur **only** inside explicit offline sync commands (`boresight ingest ...` / `scripts/boresight_ingest.py`).
2. **Loopback, Strict Offline CSP, Auth & Prompt-Injection Hardening**:
   - Server binds to `127.0.0.1:8787` with zero OAuth (`--readonly` / `BORESIGHT_READONLY=1` supported for read-only container bind mounts); pure ASGI `_SecurityHeadersMiddleware` emits strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
   - Optional static `BORESIGHT_API_TOKEN` (`_BearerAuthMiddleware`) accepts both `Authorization: Bearer <token>` and `x-api-key: <token>` across `/api/*` and `/v1/*` while keeping `/api/v1/system/health` accessible.
   - `POST /api/mcp` enforces `Origin` validation (`403`), `64 KiB` max body (`413`), and `<= 10` JSON-RPC batch size (`400`). `POST /api/v1/enrich` enforces `10 MiB` body cap (`413`) and rejects XML `<!DOCTYPE`/`<!ENTITY` XXE (`400`). `GET /api/v1/docs` guards `source_path` traversal (`400`). `pack import` rejects zip-slip, tar-slip, and symlinks.
   - All 5 streaming routes propagate `request.is_disconnected()` -> `cancel_event` to abort abandoned ASMIE generations cleanly; bounded `_ctx_pool.get(timeout=...)` returns clean HTTP `503` under contention.
   - All third-party report/write-up text injected into ASMIE across all 7 LLM routes (`/api/v1/ask`, `/api/v1/agent/run`, `/api/v1/triage`, `/v1/chat/completions`, Ollama `/api/chat` & `/api/generate`, and Anthropic `/v1/messages`) strips invisible Unicode bidi/tag characters, neutralizes ChatML/Llama3/Gemma3/Phi4 control tokens, and encloses untrusted text in per-request nonce `<untrusted_data nonce="..." source="..." report_id="...">...</untrusted_data>` delimiters (`30/30` red-team vectors defended).
   - UI renders Markdown with raw HTML disabled, `javascript:` URIs stripped, and remote `<img>` tracking pixels neutralized into safe outbound links.
3. **Cryptographic Auditability & Repo Quality Gates**:
   - Every tool invocation (`agent`, `mcp_http`, `mcp_stdio`, `rest`, `sdk`, `cli`, `ask`, `triage`, `hunt`, `enrich`) records a hash-chained `HMAC-SHA256` receipt in `tool_receipts` signed with the local 32-byte key (`data/.receipt_key`, chmod `0600`).
   - `scripts/check_repo.py` enforces exact 24-point version parity across manifests, `.dockerignore` hygiene, 40-char GitHub Action SHA pins, zero `U+2014` em-dashes across all tracked text files, zero remote CDNs in `frontend/dist/`, zero forbidden outbound HTTP imports in runtime modules, SVG/PNG integrity, and secret hygiene.

---

## 3. Verified Runtime, Hardware & Provisioned Model Specifications

All specs below are empirically verified on the target machine (Ubuntu 24.04.5 LTS, Intel Core i7-8850H 6C/12T AVX2+FMA+F16C, 62 GiB RAM, NVMe storage):

### 3.1 ASMIE v0.4.0 Bare-Metal LLM Runtime (Provisioned & Benchmarked)

| Parameter | Verified Canonical Value | Rationale |
|---|---|---|
| **Shared Library** | `asmie/build/libasmie.so` (`v0.4.0`, 114 exported symbols; cross-platform `.so` / `.dylib` / `.dll` resolution in `config.py`) | Built CMake Release + Ninja, 8/8 CTest suites PASS, `mcp_server`/`agent_tool_calling`/`local_rag` selftests PASS. |
| **Python Binding** | `asmie/bindings/python/asmie.py` (`BORESIGHT_ASMIE_LIB` / `ASMIE_LIB_PATH`) | Zero-pip `ctypes` binding (`AsmieModel`, `AsmieContext`, `AsmieGrammar`, `AsmieLora`, `sha256_hex`, `hmac_sha256`). |
| **Host ISA Backend** | `x86_64-avx2-fma` + `x86_64-avx2-frontier` (`isa_mask=0x00000000000000ff`) | Auto-dispatched at runtime via CPUID. |
| **Provisioned LLM** | `data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf` (`1.86 GiB`) | SHA-256: `282085f05511706c7b59b32ccabfc452f214771076298c29183e595c576417e0`. `Q4_0` unlocks ASMIE's AVX2 **tiled prefill GEMM (`gemm_tiled_q4_0_q8_0`)** and **fused Gate+Up SwiGLU** across all 253 quantized weight matrices. |
| **Mandatory Tokenizer** | `data/models/llm/qwen2.5-coder-3b-instruct.tokenizer.json` via HF Rust `tokenizers 0.21.1` on `/usr/bin/python3.12` | **CRITICAL**: Rust `tokenizers` encodes in **`0.64 ms`** and preserves `<|im_start|>=151644` / `<|im_end|>=151645`; ASMIE's built-in C linear-scan BPE takes `4,764 ms` (**7,444x slower**) on 151K vocab and does not collapse special tokens. **ALWAYS** encode via HF `tokenizers` and call `ctx.generate_tokens(ids, stop_token_id=151645, ...)` / `ctx.eval_batch(ids, pos0)`: NEVER `ctx.generate(str)`. |
| **ChatML Prompt Format** | `<|im_start|>system\n{sys}<|im_end|>\n<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n` | Stop token ID: `151645` (`<|im_end|>`). |
| **Optimal Context Config** | `threads=6`, `kv_dtype="i8"`, `max_seq_len=4096` (up to `8192`), `max_batch_tokens=64`, `kv_sink_len=4`, `use_mmap=True` | Measured: **`33.44 tok/s` prefill**, **`11.61 tok/s` decode**, `0.019 s` mmap load, `46.5 MiB` arena at 2K (`~160 MiB` at 8K). Pin `threads=6` (physical cores; 12T is slower due to HT contention). Reserve `turboquant_kv=True` for `>16K` contexts. |
| **Context Pool** | Single shared read-only `AsmieModel` + bounded pool of `AsmieContext` (default `pool_size=1` for 6-core peak speed, configurable up to `2` via `BORESIGHT_CTX_POOL`) | Guarded by `asyncio.Semaphore` + worker thread executor (`run_in_executor`) so SSE/NDJSON streaming never blocks FastAPI's event loop. |
| **Prefix Caching (`ASPX`)** | Pre-evaluate static system + tool-schema prompt once -> `blob = ctx.prefix_save()` (`1.2-8.2 MiB`), restore per request via `ctx.prefix_restore(blob)` | Cuts restore from `10,537.7 ms` -> **`117.28 ms`** (**`89.8x`** faster restore / **`22.0x`** end-to-end TTFT speedup). |
| **Constrained Decoding** | `json_mode=True` (RFC 8259 JSON FSM) & `AsmieGrammar.enum([...])` | Verified live on `Qwen2.5-Coder-3B Q4_0`: eliminates malformed tool-call JSON and enforces structured `/triage` verdicts (`6/6` exact 18-class ENUM accuracy). |
| **Hot-Swappable `.asml` LoRA** | Config `BORESIGHT_LORA_PATH` + `BORESIGHT_LORA_SHA256` -> `AsmieRuntime.verify_lora()` + `ctx.attach_lora(AsmieLora(...))` (`1.32 us/op` Python / `0.34 us/swap` C99) | Direct PEFT conversion via `asmie/tools/convert_to_asmie.py <base.gguf> --export-lora out.asml --lora-safetensors adapter_model.safetensors --lora-rank 16 --lora-alpha 32 --lora-targets auto --sha256`. |

### 3.2 Provisioned 100% Offline ONNX Embedding Engine & Vector Contract

| Embedder | Size | Dim | Throughput (6x1T ORT, length-sorted) | Int8 Cosine Err | Path & SHA-256 |
|---|---:|---:|---|---:|---|
| **`all-MiniLM-L6-v2` (DEFAULT)** | `22 MiB` | `384` | **221.4 texts/s** (short) / **37.0-49.9 passages/s** (long) | `0.00078` | `data/models/embedders/all-MiniLM-L6-v2/model_int8.onnx` (`afdb6f1a0e45b715d0bb9b11772f032c399babd23bfc31fed1c170afc848bdb1`), mean+L2, no query prefix |
| **`bge-small-en-v1.5` (OPTIONAL)** | `33 MiB` | `384` | **126.6 texts/s** (short) / **20.3 passages/s** (long) | `0.00074` | `data/models/embedders/bge-small-en-v1.5/model_int8.onnx` (`bf64d05457cb391fa88d045faf5927a15ea36d96228ddf23ea970087afdc1197`), CLS+L2, query prefix `"Represent this sentence for searching relevant passages: "` |

- **Symmetric Int8 Vector Convention** (exact match with ASMIE `examples/19_local_rag_hybrid_search/local_rag.c`):
  - Given L2-normalized FP32 vector `v` (`dim=384`), compute `scale = max(|v|) / 127.0` (fallback `1.0` if zero), quantize `q = np.clip(np.round(v / scale), -127, 127).astype('<i1')` (384 bytes), store `(vector=q.tobytes(), scale=float(scale), norm=float(np.linalg.norm(q)))`.
  - Fast in-RAM search in Python/NumPy: load row-major `int8[N, 384]` + `float32[N]` scales (`~29 MiB` for all `74,840` vectors); score unit FP32 query `u` via `(Q.astype(np.float32) @ u) * scales` in milliseconds on AVX2.
  - Exact zero-copy cross-language parity: Rust (`2.04 ms`), C99 (`3.43 ms`), Go (`7.98 ms`), and Node 25 (`14.47 ms`) achieve `0.000000` (`< 1e-6`) cosine delta over `vectors/asmie_rag_v1.bin`.
- **Retrieval v4, Native C99 Int8 SIMD & Graph Scoring (`engine/embeddings.py`, `native/boresight_simd.c`)**:
  - **Exact Security-ID Fast-Path**: Standalone and embedded security identifiers (`CVE-*`, `CWE-*`, `T\d{4}(.\d{3})?`, `CAPEC-*`, `WSTG-*` with v4.2-to-v5 mapping, `EDB-*`, `#report_id`) resolve deterministically (`100.0%` Hit@1 across `9/9` IDs in hybrid, lexical, and quick search, `16.0 ms` p50).
  - **20 Security Acronym Expansions, Native C99 AVX2/AVX-512 VNNI/NEON SIMD & `entity_links` Graph Boost**: Expands terse offensive acronyms (`IMDS`, `SSRF`, `IDOR`, `JWT`, `BOLA`, `SSTI`, `XXE`, `CORS`, `CSRF`, `RCE`, `LFI`, `SQLI`, etc.; `1.0000` MRR / P@10), scores the `74,840 × 384d` Int8 matrix directly in native C99 SIMD (`29.04 MB` RAM, `5.0x` cut, `3.81 ms` dense scoring), applies 1-hop boosts across `28,378` `entity_links` edges, and fuses calibrated cross-scope RRF (`scope='all'` held-out N=100 hybrid MRR@10 **`0.9675`**, `96.0%` Hit@1, `41.35 ms` p50).
  - **SQL & Cache Speedups (`core/db.py`, `db/schema.sql`)**: 52 canonical SQLite performance indexes + rewritten `get_graph()` `surfaces` join (`13.6x` faster cold `1.51 s`, `1,278x` faster warm `0.018 ms`) + monotonic `meta` cache stamps (`data_version()` **`0.014 ms`**, `1,506x` faster; `semantic_map()` **`0.049 ms`** warm, zero operational cache thrashing).
- **2D Command Deck Semantic Projection (`GET /api/semantic-map`)**:
  - Exact deterministic (`seed=42`) 2D PCA over all `15,316` report vectors, centered by median and normalized via robust IQR-scaled smooth `np.tanh(z / 2.2)` so points float organically strictly inside `(-1, 1)` with `0%` artificial boundary-wall stacking.
  - Projects `1,793` balanced lateral technique vectors across all 11 feeds and `1,863` CISA KEV CVE vectors into the same 2D basis, precomputes top-3 `MITRE-ATTACK` / `OWASP-CheatSheets` / `SigmaHQ` red-to-blue cross-links per class beacon, and caches serialized JSON bytes in RAM (warm `0.053 ms` in-process / `15.3 ms` HTTP, `674 KiB` gz, auto-invalidated via `PRAGMA data_version` + `meta.data_at`).
- **Python Environment Rule**: Always use Python `3.12` (`.venv/bin/python`, never pyenv 3.9).

### 3.3 Empirically Verified Steady-State Disk Footprint (`~2.8 GiB`)

| Artifact | Verified Footprint | Notes |
|---|---:|---|
| `asmie/build/` Release build | `21 MiB` | `libasmie.so` (`525 KB`), `asmie-cli` (`546 KB`), tests |
| `data/models/` (`Qwen2.5-Coder-3B Q4_0` + tokenizer + MiniLM & BGE-small INT8 ONNX) | `2.0 GiB` | Provisioned & SHA-256 verified |
| `data/boresight.db` (`15,316` H1 + `11` lateral feeds + `6,354` CVEs + 6x FTS5 + `74,840` Int8 vectors) | `295 MiB` | Sparse 7-dir `nuclei-templates` (`13.0 MiB` vs 814.5 MiB) |
| `data/subdomains/` + `data/logos/` + `frontend/dist/` | `14 MiB` | `169` Chaos `.txt.gz`, `340` logos, self-hosted SPA + WOFF2 |
| `data/trainset/` (`61,572` records, 5 tracks x 3 splits + card + manifest) | `114 MiB` | Zero-drift, zero-leakage JSONL ready for SFT/LoRA/DPO/embedding training |
| `data/portable/latest/` (`532/532` SHA-256 verified pack + `ARAG v1`) | `392 MiB` | Clean `VACUUM`'d `DELETE`-mode `.db` (`52` indexes) + JSONL.gz + subdomains + logos + `asmie_rag_v1.bin` |
| **Total Steady-State Footprint** | **`~2.8 GiB`** | **0 external cloud dependencies** |

---

## 4. Concrete Directory Layout

```text
boresight/
├── asmie/                              # Pinned git submodule: ASMIE v0.4.0 + build/libasmie.so
├── db/
│   └── schema.sql                      # Canonical 360° portable SQLite WAL + 6x FTS5 schema
├── docs/
│   ├── ARCHITECTURE.md                 # This blueprint
│   ├── BENCHMARKS.md                   # Empirical hardware benchmarks & footprint report
│   ├── BRANDING.md                     # Brand identity, collision audit, visual tokens
│   ├── BRAND_AND_SEO.md                # Asset inventory, dark/light palettes, GitHub SEO kit
│   └── VERIFICATION.md                 # Independent end-to-end & deep QA verification report
├── pyproject.toml                      # Python 3.12 packaging & `boresight` CLI entry point (`v0.6.0`)
├── backend/
│   └── boresight/
│       ├── __init__.py                 # Package metadata & version (`0.6.0`)
│       ├── config.py                   # BORESIGHT_* env vars (incl. BORESIGHT_READONLY), cross-platform ASMIE lib resolution
│       ├── models.py                   # Verified HF model registry (`full`, `embedder-only`, `bge`, `all`), resumable SHA-256 pull
│       ├── main.py                     # FastAPI app factory, pure ASGI CSP + Bearer/x-api-key middleware, lifespan, SPA mount
│       ├── cli.py                      # `boresight` CLI (init, models, serve, mcp-stdio, search, hunt, enrich, ask, triage, add-doc, doctor, pack)
│       ├── sdk.py                      # Zero-server in-process Python SDK (`BoresightKB`, `readonly=True` safe)
│       ├── core/                       # Deterministic corpus, taxonomy, bypasses, CVEs, Chaos, workflows & 16 tools
│       │   ├── db.py                   # SQLite WAL access, 5 indexes, PRAGMA data_version cache, graph/program/cve matrices
│       │   ├── taxonomy.py             # Exact 18 classes, MENTIONS, 27 TITLE_RULES (load-bearing order), STATUSES
│       │   ├── defences.py             # 18 protection tags, BYPASS/REFIX, fence-aware passages(), payloads(), refs
│       │   ├── cves.py                 # 100-char ReDoS-safe parse_tech(), same_product() aliases, looks_affected()
│       │   ├── subdomains.py           # LRU-cached gzipped Chaos subdomain reader
│       │   ├── custom_docs.py          # CRUD, ?q= FTS5 search & source_path traversal guard for private pentest notes
│       │   ├── workflows.py            # First-class `hunt_target()` & `enrich_findings()` (5 formats + XXE/size guards)
│       │   └── tools.py                # All 16 read-only canonical tools + aliases
│       ├── engine/                     # Native 100% local ASMIE intelligence layer
│       │   ├── asmie_runtime.py        # ctypes libasmie wrapper, HF Rust tokenizer, bounded ctx pool, cancel_event, ASPX, FSM, .asml
│       │   ├── embeddings.py           # ONNX INT8 embedder + Retrieval v4 (exact-ID, acronyms, C99 SIMD, entity_links, RRF) + 2D PCA map
│       │   ├── receipts.py             # Hash-chained HMAC-SHA256 receipt ledger, keyring rotation & chain verifier
│       │   └── agent.py                # /ask, /agent/run (SSE ReAct), /triage (+ finding_draft_md), nonce untrusted_data fencing
│       ├── api/                        # HTTP/MCP/OpenAI/Ollama/Anthropic/Command Deck routers
│       │   ├── mcp.py                  # POST /api/mcp + mcp-stdio: 16 tools + 5 boresight://* MCP resources
│       │   ├── openai_compat.py        # /v1/models, /v1/chat/completions (streaming tools/tool_calls/stop/usage), /v1/embeddings
│       │   ├── ollama_compat.py        # /api/{version,tags,ps,show(tools),embed,embeddings,generate,chat(streaming tools)}
│       │   ├── anthropic_compat.py     # POST /v1/messages (tools/tool_use/stop_sequences/SSE) + /v1/messages/count_tokens
│       │   ├── v1.py                   # /api/v1/{hunt,enrich,diff,export,ask,agent/*,triage,semantic_search,similar,docs,engagements,receipts,system/*,<tool>}
│       │   └── atlas.py                # /api/{semantic-map,semantic-neighbors,program-matrix,cve-matrix,graph,leaves,chains,reports,...}
│       ├── ingest/                     # Resumable offline corpus fetchers & indexers (h1_csv, h1_details, h1_api, indexer, feeds, lateral, runner)
│       └── pipeline/                   # Embeddings, 5-track 61.6K trainsets, ARAG v1 portable pack + safe .tar.gz/.zip importer & LoRA guide
├── scripts/
│   ├── check_repo.py                   # Zero-dep repo hygiene, 24-point version parity, .dockerignore, 40-char SHA pins, zero-em-dash U+2014 & offline audit
│   ├── eval_retrieval.py               # Reproducible read-only Retrieval v4 & SQL latency benchmark harness (--strict / --quick / --fixture)
│   ├── eval_suite.py                   # 5-suite offline eval & 30-vector adversarial red-team gate (--strict / --suite redteam)
│   ├── boresight_ingest.py             # Standalone CLI entry for `boresight.ingest.runner`
│   ├── sync_corpus.sh                  # Resumable full-corpus & lateral sync script (auto-resolves Python 3.12)
│   ├── boresight_pipeline.py           # Standalone CLI entry for `boresight.pipeline.runner`
│   └── build_knowledge_pack.sh         # End-to-end embed -> trainset -> portable pack builder
├── frontend/                           # Vite + React 19 + TypeScript 5 SPA (5-Lens Command Deck, /enrich, /workspace, Dark & Light Vellum themes)
├── examples/                           # 65 runnable examples across 10 tracks (`01_`..`10_`) + `run_all_smoke.sh`
├── tests/                              # Full verification & deep QA suite (`test_v03_eval_and_qa.py`, `test_v02_deep_qa.py`, `test_offline_ui.py`, ...)
└── data/                               # Runtime artifacts (gitignored: boresight.db, models/, logos/, subdomains/, trainset/, portable/, .receipt_key)
```

---

## 5. 360° Portable & Embeddable Knowledge Base Specification

### 5.1 Surface 1: In-Process Zero-Server Python SDK (`backend/boresight/sdk.py`)

Any Python script, security agent, scanner bridge, or notebook embeds the entire KB directly from a single `.db` file with **zero HTTP server**:

```python
from boresight.sdk import BoresightKB

with BoresightKB("data/boresight.db", readonly=True) as kb:
    hits = kb.hybrid_search("bypass SSRF IPv4 allowlist via redirect", scope="sections", limit=8, rrf_k=60, alpha=0.55)
    similar = kb.similar_reports(report_id=341876, limit=5)
    playbook = kb.get_testing_playbook("SSRF", program="Shopify")
    cves = kb.find_cves(["apache 2.4.49", "grafana 8.3.0"])
    smap = kb.semantic_map(include_lateral=True, include_kev=True)
    neighbors = kb.semantic_neighbors(341876, limit=10)
```

- Enforces strict `PermissionError` when `readonly=True` is invoked on mutating calls (`add_custom_doc`, `delete_custom_doc`), enabling safe concurrent multi-thread/multi-process embedding inside CI, scanner pipelines, or container volumes.
- Vector matrix loads lazily on first semantic call (`~29 MiB` RAM for all `74,840` Int8 vectors).

### 5.2 Surface 2: Dual MCP Servers (Stdio + Streamable HTTP)

Both transports share the exact same JSON-RPC 2.0 dispatcher (`backend/boresight/api/mcp.py`), protocol versions `["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]`, 4 prompts (`hunt_program`, `check_finding`, `triage_scanner_output`, `analyze_cve`), and cryptographic `tool_receipts`:

- **Stdio MCP**: `boresight mcp-stdio [--db data/boresight.db] [--readonly]` for Claude Code, Cursor, Antigravity, Windsurf, Zed, and local CLI agents (zero open TCP ports).
- **Streamable HTTP MCP**: `POST /api/mcp` stateless JSON-RPC 2.0 with `Origin` guard (`403`), `64 KiB` body cap (`413`), `<= 10` batch cap (`400`), and `POST`-only dispatch (`405`).
- **16 MCP Read-Only Tools & 5 MCP Resources** (canonical `boresight_*` names; `tools/call` transparently resolves `hexbrain_*` and unprefixed aliases; `resources/list`, `resources/templates/list`, `resources/read` expose `boresight://stats`, `boresight://classes`, `boresight://report/{id}`, `boresight://cve/{id}`, `boresight://program/{name}`):
  1. `boresight_list_classes`: all 18 classes + weaknesses + counts + bounties
  2. `boresight_search_reports`: FTS5 + filters (`topic`, `program`, `min_severity`, `min_bounty`, `status`, `search_writeups`, `sort`, `limit`, `offset`)
  3. `boresight_get_report`: full report + extended H1 metadata (`cvss_score`, `cvss_vector`, `cwe_id`, `original_report_id`, `requests_seen`, `summary`, `writeup`); strictly offline
  4. `boresight_get_testing_playbook`: reproduction-scored reports (`log10(votes+10) * (hasSteps?2:1) * (hasHttpReq?1.3:1)`) + chained classes
  5. `boresight_get_program_history`: top classes, payouts, rejection/informative rates, over-/under-represented classes vs global baseline
  6. `boresight_find_bypasses`: 18 protection categories + passage search (`-bm25 + 0.6*log10(votes+10) + (BYPASS?1.5:0)`) + fix-regression chains (`report_refs`) + lateral cross-links
  7. `boresight_find_payloads`: source-filterable topics & extracted code blocks across all 11 lateral feeds
  8. `boresight_plan_tests`: feature-to-class lift ranking (`n * min(6, lift)^1.2`, hybrid-boosted with semantic hits)
  9. `boresight_find_cves`: technology/version CVE lookup with 100-char ReDoS-safe `parse_tech()`, `same_product()` aliases, `looks_affected()`, KEV/EPSS, Nuclei CLI hints
  10. `boresight_get_attack_surface`: Chaos subdomains with explicit `in_scope_guaranteed: false` warning
  11. `boresight_get_cve`: full CVE + KEV/EPSS + Nuclei YAML check
  12. `boresight_semantic_search`: Retrieval v4 hybrid Dense Int8 (C99 AVX2/AVX-512 VNNI/NEON SIMD) + BM25 RRF + `entity_links` graph boost + exact-ID search across reports, passages, 11 lateral feeds, CVEs, and custom docs (tunable `mode`, `rrf_k`, `alpha`)
  13. `boresight_similar_reports`: cosine nearest-neighbor lookup by `report_id` + duplicate-graph (`original_report_id`) + bypass-chain (`report_refs`) neighborhood
  14. `boresight_search_custom_docs`: hybrid search over user-ingested private pentest notes & internal write-ups
  15. `boresight_hunt_target`: 1-command offline Target Attack Dossier synthesizing program history, payout quartiles, Chaos surface, stack CVEs/KEV, playbooks, bypasses, and ATT&CK/OWASP/SigmaHQ frameworks
  16. `boresight_enrich_findings`: multi-scanner & SBOM enricher (`nuclei`, `burp`, `sarif`, `nmap`, `sbom`) emitting P0-KEV..P3-INFO prioritization, H1 precedents, Nuclei CLI, ATT&CK/OWASP/SigmaHQ, Markdown & SARIF 2.1.0

### 5.3 Surface 3: OpenAI, Ollama, Anthropic (with Native Tool Calling), REST v1 & Command Deck APIs

1. **OpenAI-Compatible Local Endpoints (`api/openai_compat.py`)** (`OPENAI_BASE_URL=http://127.0.0.1:8787/v1`):
   - `GET /v1/models`: returns `qwen2.5-coder-3b-instruct`, `boresight-analyst` (RAG-grounded), `all-MiniLM-L6-v2`, `bge-small-en-v1.5`.
   - `POST /v1/chat/completions`: OpenAI chat format (`stream: true|false`, `tools`, `tool_choice`, `tool_calls`, `role: "tool"`, `stop`, `stream_options.include_usage`) routed through ASMIE v0.4.0 (`boresight-analyst` auto-grounds via hybrid RAG).
   - `POST /v1/embeddings`: OpenAI embeddings format backed by local ONNX INT8 embedder (`384`-dim L2-normalized floats, allowlisted model check).
2. **Ollama-Compatible Local Endpoints (`api/ollama_compat.py`)** (`OLLAMA_BASE_URL=http://127.0.0.1:8787`):
   - `GET /api/version`, `GET /api/tags`, `GET /api/ps`, `POST /api/show` (advertises `"tools"` capability): exposes `boresight-analyst:latest`, `qwen2.5-coder:3b-q4_0`, `all-minilm-l6-v2:int8`, `bge-small-en-v1.5:int8`.
   - `POST /api/embed` & `POST /api/embeddings`: 384d offline ONNX INT8 embeddings (single text or batch up to 256 items).
   - `POST /api/generate` & `POST /api/chat`: blocking JSON + `application/x-ndjson` streaming, `tools`/`tool_calls`, `format: "json"` RFC 8259 FSM mode, `options: { num_predict, temperature, top_p, top_k, seed, stop, repeat_penalty }`, auto-grounded RAG for `boresight-analyst:latest`.
3. **Anthropic Messages API (`api/anthropic_compat.py`)** (`ANTHROPIC_BASE_URL=http://127.0.0.1:8787`):
   - `POST /v1/messages`: accepts `x-api-key`, `anthropic-version`, string or content-block `system` & `messages`, `tools`, `tool_choice`, `tool_use`/`tool_result` blocks, `stop_sequences`, real `input_tokens` in `message_start`, blocking JSON, and full 6-event SSE streaming (`message_start`, `content_block_start`, `content_block_delta`, `content_block_stop`, `message_delta`, `message_stop`).
   - `POST /v1/messages/count_tokens`: exact local token counting via HF Rust `tokenizers`.
4. **Native REST v1 & ASMIE Intelligence Endpoints (`api/v1.py`)**:
   - `POST /api/v1/hunt` (Target Attack Dossier) & `POST /api/v1/enrich` (5-format scanner/SBOM enricher with `10 MiB` `413` & XXE `400` guards).
   - `GET|POST /api/v1/{tool}`, `GET /api/v1/openapi.json` (OpenAPI 3.1.0).
   - `GET|POST /api/v1/semantic_search`, `GET /api/v1/similar/{report_id}`.
   - `POST /api/v1/ask`, `POST /api/v1/agent/run` (ReAct SSE + `json_mode=True` + `ASPX` prefix cache + HMAC receipt chain), `GET|DELETE /api/v1/agent/sessions/{id}`, `GET /api/v1/receipts`, `POST /api/v1/triage` (now includes `finding_draft_md`).
   - `GET|POST /api/v1/docs` (with `?q=` FTS5 filtering & `source_path` traversal `400`), `DELETE /api/v1/docs/{slug}` (strict `403` when server runs `--readonly`).
   - `GET /api/v1/ingest/status`, `GET /api/v1/system/health`.
5. **5-Lens Command Deck & UI Read Endpoints (`api/atlas.py`)**:
   - `GET /api/semantic-map?include_lateral=1&include_kev=1`, `GET /api/semantic-neighbors/{report_id}?limit=10`, `GET /api/program-matrix?limit=120`, `GET /api/cve-matrix?limit=6000`, `GET /api/chains`.
   - `GET /api/graph`, `GET /api/leaves`, `GET /api/program-dots`, `GET /api/reports`, `GET /api/report/{id}`, `GET /api/bypasses`, `GET /api/bypasses/{tag}`, `GET /api/payloads`, `GET /api/payloads/{topic}`, `GET /api/cves`, `GET /api/cve/{id}`, `GET /api/cve-band`, `GET /api/cve-core`, `GET /api/cve-find`, `GET /api/subdomains`, `GET /api/subdomains/download`, `GET /api/search/quick`, `GET /logos/{filename}`.

### 5.4 Surface 4: CLI (`boresight` · 21 Commands)

- `boresight init [--embedder-only] [--from-pack DIR|ARCHIVE] [--pull-pack] [--expected-sha256 HEX] [--seed-limit N] [--dry-run] [--json]`
- `boresight models list|verify|pull [--profile full|default-3b|embedder-only|bge|all|edge|workstation-7b|reranker-minilm] [--fast] [--dry-run] [--json]`
- `boresight serve [--host 127.0.0.1] [--port 8787] [--uds PATH] [--ssl-certfile F --ssl-keyfile F] [--state-db PATH] [--readonly] [--sandbox] [--lora path.asml]`
- `boresight mcp-stdio [--db data/boresight.db] [--readonly]`
- `boresight hunt <target> [--focus F] [--tech T]... [--with-llm] [--format md|json] [--out FILE]`
- `boresight enrich <file|-> [--format auto|nuclei|burp|sarif|nmap|sbom|ebpf-sentinel|metamorph|bulkhead|caplock] [--fail-on kev|critical|high|...] [--baseline FILE] [--fail-on-new] [--watch DIR] [--sarif-out FILE]` (exits `2` on policy breach)
- `boresight diff <baseline> <current> [--fail-on ...] [--fail-on-new] [--format md|json]`
- `boresight ask "<question>" [--program X] [--readonly] [--format md|json]`
- `boresight search "<query>" [--mode hybrid|semantic|lexical] [--source SRC] [--format table|json|jsonl|md]`
- `boresight triage --title "..." --desc "..." [--program X] [--cvss-vector V] [--template h1|bugcrowd|intigriti|jira|ghsa] [--readonly] [--draft] [--out FILE] [--format json|md]`
- `boresight add-doc <file.md> [--program X] [--class SSRF] [--tags a,b]` / `boresight doc list|show|delete|import-dir`
- `boresight session list|show|export|delete` / `boresight receipts list|verify|rotate|checkpoint`
- `boresight engagement create|list|show|pin|export|delete [--format md|json|bundle]`
- `boresight export --target metamorph|bounty-report-studio|ebpf-sentinel|bulkhead-kev-catalog|ironforge-cti-pack|caisson-pov-seed`
- `boresight pack export|verify|import|pull <dir|.tar.gz|.zip>`
- `boresight backup --out FILE` / `boresight restore FILE` / `boresight completion bash|zsh|fish`
- `boresight doctor [--fast] [--embedder-only] [--json]`

### 5.5 Surface 5: Portable Knowledge Pack (`data/portable/boresight-pack-<stamp>/`)

Zero-lock-in `392 MiB` export (`532/532` SHA-256) consumable directly from Rust, ISO C99, Go, Node.js 25 (`node:sqlite`), Python, ASMIE, DuckDB, or FAISS:

```text
data/portable/boresight-pack-<stamp>/
├── manifest.json                 # Schema ver, data_at, embedder SHA-256, row counts, SHA-256 of EVERY file
├── boresight.db                  # Standalone VACUUM'd SQLite file (PRAGMA journal_mode=DELETE)
├── jsonl/
│   ├── reports.jsonl.gz          # All 15,316 H1 reports (structured metadata + summary + body)
│   ├── sections.jsonl.gz         # 43,082 fence-aware body+summary passages
│   ├── techniques.jsonl.gz       # 10,088 entries across 11 lateral infosec sources
│   ├── cves.jsonl.gz             # 6,354 Nuclei + KEV + EPSS CVEs
│   ├── bypasses.jsonl.gz         # report_tags + report_refs chains
│   └── custom_docs.jsonl.gz      # Optional (excluded by default via --exclude-private)
└── vectors/
    ├── reports.i8.bin / .scales.f32.bin / .ids.json
    ├── sections.i8.bin / .scales.f32.bin / .ids.json
    ├── techniques.i8.bin / .scales.f32.bin / .ids.json
    ├── cves.i8.bin / .scales.f32.bin / .ids.json
    └── asmie_rag_v1.bin          # 64B-aligned zero-copy ARAG v1 binary (74,840 vectors + trailing SHA-256)
```

---

## 6. Comprehensive Trainset Pipeline (`data/trainset/`)

Owned by `backend/boresight/pipeline/trainset_builder.py`, turning all fetched HackerOne reports + passages + 11 lateral feeds + bypasses + CVEs into `61,572` training-ready ML records with **strict leakage prevention**:

### 6.1 Deduplication, Quality Filtering & Leakage-Free Stratified Splitting

1. **Duplicate-Cluster Grouping**: Reports linked via `original_report_id`, identical normalized `(program, title)`, or identical `raw_json_sha256`/body prefix hash are grouped via Union-Find into a single cluster ID. An entire duplicate cluster is assigned atomically to `train`, `val`, or `test`: **zero cross-split leakage**.
2. **Stratified Split**: Deterministic (`seed=42`, default `85% train / 7.5% val / 7.5% test`) stratified across the 18 vulnerability classes (`class_of(weakness)`) so rare classes (`MEM`, `CRYPTO`, `SQLI`) maintain proportional representation in `val` and `test`.
3. **Quality Gates**: Strip HTML/tracking-pixel noise, normalize CRLF, enforce minimum character thresholds (`>= 200` chars for SFT/CPT write-ups), flag `summaries[]`-only reports cleanly, and exclude malformed empty stubs.

### 6.2 Five Output Tracks (`61,572` Total Records · `114 MiB`)

| Track | Files (`data/trainset/<track>_{train,val,test}.jsonl`) | Exact Schema & Purpose |
|---|---|---|
| **1. Security SFT Chat** | `sft_chat_{train,val,test}.jsonl` (`17,158`) | OpenAI/ChatML `{"messages": [...], "task": "...", "report_id": ..., "class_id": ...}` covering triage, test planning, bypass analysis, root-cause remediation, and CVE verification. |
| **2. Grounded Tool-Use SFT** | `tool_use_sft_{train,val,test}.jsonl` (`3,081`) | Multi-turn MCP/ReAct trajectories (`6,010/6,010` schema-valid calls across all `16/16` tools) training local models & ASMIE `.asml` LoRAs to invoke Boresight tools in valid RFC 8259 JSON and cite `#report_id` / `CVE-*` faithfully. |
| **3. Contrastive Embedding Triplets** | `embedding_triplets_{train,val,test}.jsonl` (`11,441`) | De-leaked `{"query", "positive", "hard_negative", "kind"}` (`0.00%` title-in-query leak) for domain-specific bi-encoder fine-tuning. |
| **4. Continued Pretraining (CPT)** | `cpt_corpus_{train,val,test}.jsonl` (`27,472`) | Clean structured Markdown covering quality-filtered H1 write-ups, lateral guides, and Nuclei CVE advisories. |
| **5. Preference / DPO Pairs** | `dpo_pairs_{train,val,test}.jsonl` (`2,480`) | Contrasts high-signal resolved/cited answers against unique length-matched hard-rejected negatives (`99.96%` unique). |

Plus `data/trainset/dataset_card.md`, `data/trainset/manifest.json` (`18/18` SHA-256), and `train_lora_to_asml.py`.

---

## 7. Critical Ingestion & Porting Invariants

1. **H1 `weakness.id` != MITRE CWE**: Store `weakness.id` in `h1_weakness_id`; never write it into `cwe_id`.
2. **CVSS Synthesis**: Parse `severity.score` -> `cvss_score`; synthesize `CVSS:3.1/...` -> `cvss_vector` when `severity.metrics` is present.
3. **Chunk BOTH `body` AND `summary`**: Filter `summaries[]` by truthy `content`; chunk `body` (`origin='body'`) AND `summary` (`origin='summary'`) with a code-fence-aware splitter (`<= 1400` chars, min `60` chars, max `40` passages/report).
4. **Never Clobber Non-Zero CSV Bounties**: Merge via `COALESCE(NULLIF(excluded.bounty, 0), reports.bounty)`.
5. **Load-Bearing Regex Order & Sentinel**: Preserve exact `CLASSES` order (`SQLI`/`RCE` before `INJ`) and `TITLE_RULES` order; store `""` on no-match in `weakness_guess` and query `COALESCE(weakness, NULLIF(weakness_guess, ''))`.
6. **FTS5 & SQL Safety**: Quote every FTS5 token (`"word"`), negate SQLite's negative `bm25()` before adding log-vote bonuses, use `ESCAPE '\'` on all `LIKE` queries, and always upsert via `INSERT ... ON CONFLICT DO UPDATE` (never `INSERT OR REPLACE` on FTS-triggered tables).
7. **Polite H1 Pacing & Challenge Stop**: Default `--gap 700` ms with strict immediate stop on any HTTP `403`, `429`, or non-JSON Cloudflare response (NEVER attempt to bypass or solve anti-bot challenges). Mark `404`/`410` terminal (`detail_at = now`).
8. **Sparse Nuclei Clone**: Clone ONLY the 7 CVE subdirs (`http/cves`, `network/cves`, `javascript/cves`, `code/cves`, `headless/cves`, `dast/cves`, `websocket/cves` = 13.0 MiB) with `git clone --depth 1 --filter=blob:none --sparse`.

---

## 8. UI Routes, 5-Lens Command Deck & Local Analyst Workbench

Served as a 100% offline static Vite/React/TS SPA (`frontend/dist/`) with self-hosted `Recursive` WOFF2 fonts and zero external requests:

- `/` (**5-Lens Precision Optical Command Deck** with bidirectional URL deep-linking `?lens=&class=&weakness=&program=&report=&cve=` and Dark Obsidian `#11110E` / Light Archival Vellum `#F6F4ED` optical theme toggle `[T]`):
  - **Lens 1 (`[1]` Semantic Map)**: High-DPI 2D PCA canvas of `18,972` vectors (`15,316` H1 + `1,793` lateral + `1,863` KEV), color-by (`Class | Severity | Bounty | Corpus`), wheel zoom-to-cursor, and live vermilion/emerald **Optical Starburst** neighbor inspection on click.
  - **Lens 2 (`[2]` Optical Polar)**: Original 72-tick concentric optical reticle echoing `boresight-logo.svg` with 18 inner class arcs, outer proportional weakness ring, and 360-degree drill-down focus.
  - **Lens 3 (`[3]` Attack Chains)**: Draggable/zoomable co-occurrence & dashed emerald fix-regression bypass network with ego-network hover isolation.
  - **Lens 4 (`[4]` Programs)**: Live squarified Program Attack-Surface Treemap (`430` programs) sized by Reports / Total Bounty $ / Subdomains and tinted by Severity / Valid % / Top Class.
  - **Lens 5 (`[5]` CVE Risk)**: Interactive Year x log-EPSS Risk Scatter Matrix (`6,354` CVEs, `1,863` KEV, `5,111` Nuclei checks) with `KEV Only` / `Nuclei Ready` / `EPSS >= 10%` filters and optical lock reticle.
  - Plus collapsible **360px Live Intelligence Rail** (MITRE ATT&CK / OWASP CheatSheets / SigmaHQ tabs + 1-click "Analyze in ASMIE" & `Export .md`), toggleable **Local Analyst Drawer** (`A`), global **Find** modal (`F`/`/`), and machined **Keyboard Shortcuts** modal (`?`).
- `/enrich` (**Interactive Multi-Scanner & SBOM Enricher**): Drag-and-drop / paste Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, or CycloneDX/SPDX SBOM, 1-click sample loader, KPI strip (`P0 KEV`, `P1 High`, `P2 Med`, `Nuclei Ready`), sortable/filterable findings table, expanded detail drawer (copyable Nuclei CLI, H1 precedents, MITRE ATT&CK/CAPEC, OWASP fixes, SigmaHQ rules), and 1-click `.md` / `.json` / `.sarif` exports.
- `/analyst` (**Local Intelligence Workbench**): Multi-turn ASMIE v0.4.0 agent, live SSE token stream, collapsible ReAct tool-call & green `HMAC-SHA256` receipt inspector, workflow presets, 1-click `Export .md` / `.json`, session history sidebar, live `tok/s` / `AVX2-FMA` / `.asml` LoRA HUD (and calm `Embedder-Only Mode` pill when LLM GGUF is absent).
- `/triage` (**Pre-Report Triage Instrument**): Duplicate/informative risk gauges, hybrid nearest neighbors, program rejection profile, bounty quartiles, ASMIE JSON-structured strengthening plan, and **Submission-Ready Draft (`.md`)** tab displaying `finding_draft_md` with 1-click Copy/Download.
- `/browse` (**Corpus & Custom Notes**): Filterable report table with exact FTS5 / hybrid semantic toggle + **Custom Notes** tab (`GET /api/v1/docs?q=` FTS5 search) & quick upload drawer.
- `/class/:id`, `/program/:name` (with standalone rotating SVG `SurfaceDial` + 1-click **Generate Target Hunt Dossier** calling `POST /api/v1/hunt`), `/report/:id` (safe `react-markdown` with 1-click Copy on every code block & HTTP request card, CVSS/CWE/duplicate rail, bypass chains, semantic neighbors, `Export .md`/`.json`, `Starburst ->`, "Analyze in Workbench").
- `/bypasses`, `/bypasses/:tag`, `/payloads`, `/payloads/:topic` (11-source Knowledge & Payloads Library), `/cves`, `/cve/:id`.
- `/system` (**Bare-Metal, Corpus, Embedding, Trainset & Portable Pack Console**): Live sync progress, embedding coverage, trainset split & SHA-256 manifest status, portable pack export status, ASMIE v0.4.0 diagnostics, and cryptographic receipt audit log.

---

## 9. Unified 9-Pillar `xonoxitron` Cybersecurity Suite

**`🎯 BORESIGHT`** serves as Pillar 0B (Offline Threat-Intel, Recon, Int8 Vector Retrieval & SARIF/SBOM/OCSF Enrich Plane) inside the Unified 9-Pillar `xonoxitron` Cybersecurity Suite. Every repository runs 100% standalone on Day 1 (offline-capable, zero mandatory SaaS). `⚡ ASMIE` (`v0.5.0`), `🎯 BORESIGHT` (`v0.6.0`), `💀 METAMORPH` (`v3.2.0`), and `🛡️ BOUNTY-REPORT-STUDIO` (`v1.3.0`) operate strictly outside the zero-LLM deterministic Rust defense TCB (`🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`). See the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 ready-to-run cross-repo architectures:

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel, Authorized Offense & Disclosure (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
        BRS["🛡️ BOUNTY-REPORT-STUDIO (v1.3.0, MIT) - Zero-Dep Offline Bug Bounty & Disclosure Workbench"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.1.1, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint & Keyless LLM/MCP Broker"]
        BH["⚓ BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.1.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    OP["Out-of-Band Human Quorum (FIDO2 / RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    AS -->|"Native Submodule & Air-Gapped Sidecar (:11434)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"KEV-Enriched SARIF 2.1.0"| BRS
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    SW -->|"SARIF 2.1.0 Posture Findings"| BS

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL
    OP -->|"IntentSeal/v1 (Silicon eFuse / SL5 Locks)"| SW

    SW -->|"ironforge.toml / caplock.toml / bulkhead-hardening.toml"| IF
    SW -->|"Starter LangSec .csn Guards"| CS
    SW -->|"caplock.toml & T4 Landlock Profiles"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF Scoping"| BH
    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1 / ContainmentTrigger/v1"| BH
    BH -->|"OCSF ObservedEdgeV1 & EuCraIncidentBundleV1"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```
