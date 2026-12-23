# Boresight — System Architecture Blueprint

> **Product**: **Boresight** (formerly `cyber-asmie`) — *"Every disclosed bug, zeroed to bare metal."*
> **North Star**: A strictly stronger, faster, 100% local, 360° portable & embeddable offensive-security intelligence engine and radial vulnerability atlas — powered natively by **ASMIE v0.4.0** (ISO C99 + `x86_64-avx2-fma` assembly). Zero cloud LLMs, zero OAuth, zero runtime external network calls once corpora and models are synced.

---

## 1. How Boresight Elevates Beyond HexBrainAI

| Dimension | HexBrainAI (Baseline) | Boresight (Elevated 100% Local Engine) |
|---|---|---|
| **Reasoning & Agency** | None — static SQL/FTS5 lookup only; relies on cloud Claude/ChatGPT via MCP | Native 100% local **ASMIE v0.4.0** ReAct analyst (`Qwen2.5-Coder-3B-Instruct Q4_0`, `33.4 tok/s` prefill / `11.6 tok/s` decode, RFC 8259 JSON & ENUM constrained decoding, `74.6×` `ASPX` prefix cache, hot-swap `.asml` LoRA slot, tamper-evident `HMAC-SHA256` tool receipts) |
| **Retrieval & Ranking** | Keyword-only SQLite FTS5 + static regexes | **Hybrid Dense Int8 Vector + FTS5 BM25 + Tunable RRF(`k=60`)** across reports, passages, PayloadsAllTheThings techniques, CVEs, and user-supplied private docs; instant semantic `"find similar reports"` & duplicate-graph traversal |
| **Corpus Fidelity** | Ignores `summaries[]` during passage chunking (dropping summary-only PoCs like `#502758`); fence-unaware markdown splitter; drops CVSS/duplicate-parent/raw JSON | Chunks **both `body` and `summary`** with markdown code-fence tracking; stores `cvss_score`, synthesized `cvss_vector`, `h1_weakness_id`, `cwe_id`, `original_report_id` (duplicate graph), and compact `raw_json_gz` (~54 MiB total); sparse-clones only the 7 CVE dirs of `nuclei-templates` (**13 MiB** vs 814 MiB) |
| **360° Portability & Embeddability** | Tied to a Next.js server, Google OAuth, Google Fonts, and lazy remote `hackerone.com` fetches | **Single self-contained portable `.db` file** (SQL + FTS5 + Int8 vectors + custom docs) usable via **5 surfaces**: in-process Python SDK (`BoresightKB`), **Stdio + HTTP MCP**, **OpenAI-compatible (`/v1/*`) + REST API**, **JSON/JSONL/MD CLI**, and **Portable Knowledge Pack** (`.db` + JSONL + raw ASMIE `examples/19` Int8 vector matrices + SHA-256 `manifest.json`) |
| **Extensibility & Training** | Static HackerOne ingest only; no dataset export or specialization path | **Custom local document/note ingestion** alongside H1; **5-track ML Trainset Pipeline** (`sft_chat`, `tool_use_sft`, `embedding_triplets`, `cpt_corpus`, `dpo_pairs` with duplicate-safe stratified splits) feeding directly into PEFT -> **ASMIE `.asml` hot-swappable LoRA** (`0.34 us/swap`) |
| **Interactive Atlas & UX** | Warm-charcoal 3-lens radial dial (lookup only) | Preserves & elevates the dark-charcoal radial-dial instrument (**Vulnerabilities / Programs / CVEs / Attack-Chains**) + embedded **Local AI Analyst Workbench** (SSE streaming, live ReAct step & `HMAC` receipt inspector), **Pre-Report Triage Instrument**, **Custom Notes Panel**, and **Bare-Metal Corpus/Embedding/Trainset Console** |

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    subgraph OfflineSync["Offline Corpus, Embedding & Trainset Pipelines (CLI Only)"]
        H1["reddelexc/hackerone-reports CSV (15,316)\n+ polite resumable hackerone.com/reports/<id>.json"]
        FEEDS["PayloadsAllTheThings (MIT, 23 MiB)\nCISA KEV (1.9 MiB) + FIRST EPSS (2.9 MiB)\nSparse Nuclei CVEs (7 dirs = 13 MiB)\nOptional Chaos Subdomains + Logos"]
        PIPE["corpus-pipeline:\nINT8 ONNX Embedder (all-MiniLM-L6-v2, 384d)\n5-Track Trainsets (data/trainset/)\nPortable Pack + ASMIE Vector Bin (data/portable/)"]
    end

    subgraph PortableCore["360° Portable Single-File Core"]
        DB[("data/boresight.db\nSQLite 3.45 WAL + 6x FTS5\n+ Int8 Vector Blobs (388B/vec)\n+ Custom Docs + Sessions + HMAC Receipts")]
        MODELS["data/models/\nQwen2.5-Coder-3B Q4_0 (1.86 GiB)\nHF tokenizer.json (6.8 MiB)\nall-MiniLM-L6-v2 INT8 ONNX (22 MiB)\nOptional .asml LoRA Adapters"]
    end

    subgraph Surfaces["360° Consumption Surfaces (100% Local · BORESIGHT_OFFLINE=1)"]
        SDK["In-Process Python SDK\n(boresight.sdk.BoresightKB — Zero Server)"]
        MCPSTDIO["Stdio MCP Server\n(boresight mcp-stdio for IDEs/Agents)"]
        SERVER["FastAPI Single-Process Server (127.0.0.1:8787)\n• Streamable HTTP MCP (/api/mcp)\n• OpenAI API (/v1/chat/completions, /v1/embeddings)\n• REST Tools + OpenAPI 3.1 (/api/v1/*)\n• Native ASMIE Analyst/Ask/Triage/Semantic (/api/v1/*)\n• Radial Atlas APIs (/api/*) + Static SPA (frontend/dist/)"]
        ASMIE["libasmie.so (ASMIE v0.4.0 via ctypes)\nx86_64-avx2-fma · threads=6 · kv_dtype=i8\nJSON/ENUM Grammar · 74.6x ASPX Prefix Cache"]
        PACK["Portable Knowledge Pack\n(.db + JSONL + Raw Int8 Matrix + SHA-256 Manifest)\nFor C/ASMIE/Rust/Go/Node/DuckDB/FAISS"]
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
2. **Loopback & Prompt-Injection Hardening**:
   - Server binds to `127.0.0.1:8787` with zero OAuth; optional static `BORESIGHT_API_TOKEN` bearer gate if bound to a private LAN.
   - `POST /api/mcp` enforces `Origin` validation (same-host or `BORESIGHT_ALLOWED_ORIGINS`), `64 KiB` max body, and `<= 10` JSON-RPC batch size.
   - All third-party report/write-up text injected into ASMIE is enclosed in `<untrusted_report_content report_id="...">...</untrusted_report_content>` delimiters with explicit prompt-injection resistance rules; rendered in UI via `react-markdown` with raw HTML disabled and remote `<img>` neutralized to safe outbound links.
3. **Cryptographic Auditability**:
   - Every tool invocation (`agent`, `mcp_http`, `mcp_stdio`, `rest`, `sdk`, `cli`, `ask`, `triage`) records a hash-chained `HMAC-SHA256` receipt in `tool_receipts` using ASMIE's `sha256_hex`/`hmac_sha256` (or stdlib `hmac` with the local 32-byte key `data/.receipt_key`, chmod `0600`).

---

## 3. Verified Runtime, Hardware & Provisioned Model Specifications

All specs below are empirically verified on the target machine (Ubuntu 24.04.5 LTS, Intel Core i7-8850H 6C/12T AVX2+FMA+F16C, 62 GiB RAM, ~55 GiB NVMe free; see board `#5`, `#12`, `#14`):

### 3.1 ASMIE v0.4.0 Bare-Metal LLM Runtime (Provisioned & Benchmarked)

| Parameter | Verified Canonical Value | Rationale |
|---|---|---|
| **Shared Library** | `/home/matteo/Development/cyber-asmie/asmie/build/libasmie.so` (`v0.4.0`, 114 exported symbols) | Built CMake Release + Ninja, 8/8 CTest suites PASS, `mcp_server`/`agent_tool_calling`/`local_rag` selftests PASS. |
| **Python Binding** | `/home/matteo/Development/cyber-asmie/asmie/bindings/python/asmie.py` (`ASMIE_LIB_PATH=...`) | Zero-pip `ctypes` binding (`AsmieModel`, `AsmieContext`, `AsmieGrammar`, `AsmieLora`, `sha256_hex`, `hmac_sha256`). |
| **Host ISA Backend** | `x86_64-avx2-fma` + `x86_64-avx2-frontier` (`isa_mask=0x00000000000000ff`) | Auto-dispatched at runtime via CPUID. |
| **Provisioned LLM** | `data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf` (`1.86 GiB`) | SHA-256: `282085f05511706c7b59b32ccabfc452f214771076298c29183e595c576417e0`. `Q4_0` unlocks ASMIE's AVX2 **tiled prefill GEMM (`gemm_tiled_q4_0_q8_0`)** and **fused Gate+Up SwiGLU** across all 253 quantized weight matrices. |
| **Mandatory Tokenizer** | `data/models/llm/qwen2.5-coder-3b-instruct.tokenizer.json` via HF Rust `tokenizers 0.21.1` on `/usr/bin/python3.12` | **CRITICAL**: Rust `tokenizers` encodes in **`0.64 ms`** and preserves `<|im_start|>=151644` / `<|im_end|>=151645`; ASMIE's built-in C linear-scan BPE takes `4,764 ms` (**7,444× slower**) on 151K vocab and does not collapse special tokens. **ALWAYS** encode via HF `tokenizers` and call `ctx.generate_tokens(ids, stop_token_id=151645, ...)` / `ctx.eval_batch(ids, pos0)` — NEVER `ctx.generate(str)`. |
| **ChatML Prompt Format** | `<|im_start|>system\n{sys}<|im_end|>\n<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n` | Stop token ID: `151645` (`<|im_end|>`). |
| **Optimal Context Config** | `threads=6`, `kv_dtype="i8"`, `max_seq_len=4096` (up to `8192`), `max_batch_tokens=64`, `kv_sink_len=4`, `use_mmap=True` | Measured: **`33.44 tok/s` prefill**, **`11.61 tok/s` decode**, `0.019 s` mmap load, `46.5 MiB` arena at 2K (`~160 MiB` at 8K). Pin `threads=6` (physical cores; 12T is slower due to HT contention). Reserve `turboquant_kv=True` for `>16K` contexts. |
| **Context Pool** | Single shared read-only `AsmieModel` + bounded pool of `AsmieContext` (default `pool_size=1` for 6-core peak speed, configurable up to `2` via `BORESIGHT_CTX_POOL`) | Guarded by `asyncio.Semaphore` + worker thread executor (`run_in_executor`) so SSE streaming never blocks FastAPI's event loop. |
| **Prefix Caching (`ASPX`)** | Pre-evaluate static system + tool-schema prompt once -> `blob = ctx.prefix_save()` (`~1.2 MiB`), restore per request via `ctx.prefix_restore(blob)` | Cuts TTFT from `1,241 ms` -> **`16.63 ms`** (**`74.6×` speedup**). |
| **Constrained Decoding** | `json_mode=True` (RFC 8259 JSON FSM) & `AsmieGrammar.enum([...])` | Verified live on `Qwen2.5-Coder-3B Q4_0` — eliminates malformed tool-call JSON and enforces structured `/triage` verdicts. |
| **Hot-Swappable `.asml` LoRA** | Config `BORESIGHT_LORA_PATH` + `BORESIGHT_LORA_SHA256` -> `ctx.attach_lora(AsmieLora(...))` (`0.34 us/swap`) | Direct PEFT conversion via `asmie/tools/convert_to_asmie.py <base.gguf> --export-lora out.asml --lora-safetensors adapter_model.safetensors --lora-rank 16 --lora-alpha 32 --lora-targets auto --sha256`. |

### 3.2 Provisioned 100% Offline ONNX Embedding Engine & Vector Contract

| Embedder | Size | Dim | Throughput (6×1T ORT, length-sorted) | Int8 Cosine Err | Path & SHA-256 |
|---|---:|---:|---|---:|---|
| **`all-MiniLM-L6-v2` (DEFAULT)** | `22 MiB` | `384` | **221.4 texts/s** (short) / **37.0 passages/s** (long) | `0.00095` | `data/models/embedders/all-MiniLM-L6-v2/model_int8.onnx` (`afdb6f1a0e45b715d0bb9b11772f032c399babd23bfc31fed1c170afc848bdb1`), mean+L2, no query prefix |
| **`bge-small-en-v1.5` (OPTIONAL)** | `33 MiB` | `384` | **126.6 texts/s** (short) / **20.3 passages/s** (long) | `0.00136` | `data/models/embedders/bge-small-en-v1.5/model_int8.onnx` (`bf64d05457cb391fa88d045faf5927a15ea36d96228ddf23ea970087afdc1197`), CLS+L2, query prefix `"Represent this sentence for searching relevant passages: "` |

- **Symmetric Int8 Vector Convention** (exact match with ASMIE `examples/19_local_rag_hybrid_search/local_rag.c`):
  - Given L2-normalized FP32 vector `v` (`dim=384`), compute `scale = max(|v|) / 127.0` (fallback `1.0` if zero), quantize `q = np.clip(np.round(v / scale), -127, 127).astype('<i1')` (384 bytes), store `(vector=q.tobytes(), scale=float(scale), norm=float(np.linalg.norm(q)))`.
  - Fast in-RAM search in Python/NumPy: load row-major `int8[N, 384]` + `float32[N]` scales (~43 MiB for 15k reports + 100k sections); score unit FP32 query `u` via `(Q.astype(np.float32) @ u) * scales` (or blocked chunks) in **`< 15 ms`** on AVX2!
  - Exact C/ASMIE compatibility: `dot(q_a, q_b) / (norm_a * norm_b)` works identically over zero-copy mmap'd `int8` rows.
- **Python Environment Rule**: Always use **`/usr/bin/python3.12`** (has `fastapi 0.115.7`, `uvicorn 0.34.0`, `pydantic 2.10.6`, `httpx 0.27.2`, `numpy 1.26.4`, `onnxruntime 1.21.0`, `transformers 4.49.0`, `tokenizers 0.21.1`, `sqlite3 3.45.1`). Do **NOT** use pyenv's default Python 3.9.16.

### 3.3 Empirically Verified Disk Budget (vs ~55 GiB Free NVMe)

| Artifact | Verified Footprint | Notes |
|---|---:|---|
| `asmie/` source + Release build | `~0.25 GiB` | Already built (`libasmie.so`, `asmie-cli`) |
| `data/models/llm/` (`Qwen2.5-Coder-3B Q4_0` + tokenizer) | `1.87 GiB` | Already provisioned & SHA-256 verified |
| `data/models/embedders/` (`MiniLM` + `BGE-small` INT8 ONNX) | `0.06 GiB` | Already provisioned & SHA-256 verified |
| `data/boresight.db` (15,316 H1 + `raw_json_gz` 54 MiB + sections + 6× FTS5 + Int8 vectors 43 MiB + PATT + KEV + EPSS + sparse Nuclei 7 CVE dirs) | `~0.45–0.60 GiB` | Sparse `nuclei-templates` (`http/cves`, `network/cves`, `javascript/cves`, `code/cves`, `headless/cves`, `dast/cves`, `websocket/cves`) = **13.0 MiB** (NEVER full-clone the 814.5 MiB repo!) |
| `data/logos/` + optional `data/subdomains/*.txt.gz` | `<= 0.05 GiB` | Gzipped Chaos lists + local resized logos |
| `data/trainset/` (5 JSONL tracks × 3 splits + card + manifest) | `~0.25–0.45 GiB` | Compressed or plain JSONL ready for SFT/LoRA/embedding training |
| `data/portable/` (standalone portable pack export) | `~0.55–0.80 GiB` | Clean `VACUUM`ed `.db` + JSONL + raw Int8 binary matrices + SHA-256 manifest |
| `frontend/dist/` (static SPA + self-hosted WOFF2 fonts) | `~0.01 GiB` | Zero remote fonts or CDN calls |
| **Total Steady-State Footprint** | **`~3.5–4.1 GiB`** | **< 7.5% of 55 GiB free space** |

---

## 4. Concrete Directory Layout

```text
/home/matteo/Development/cyber-asmie/
├── asmie/                              # [asmie-researcher — DONE] Upstream ASMIE v0.4.0 + build/libasmie.so
├── db/
│   └── schema.sql                      # [architect — DONE] Canonical 360° portable SQLite schema
├── docs/
│   ├── BRANDING.md                     # [architect — DONE] Brand, collision audit, visual tokens
│   ├── ARCHITECTURE.md                 # [architect — DONE] This blueprint
│   └── VERIFICATION.md                 # [verifier] Final verification, parity & benchmark report
├── pyproject.toml                      # [intel-backend] Python 3.12 packaging & `boresight` CLI entry point
├── backend/
│   └── boresight/
│       ├── __init__.py                 # [intel-backend] Package metadata & version
│       ├── config.py                   # [intel-backend] BORESIGHT_* env vars, paths, tunable RRF/model/LoRA config
│       ├── main.py                     # [intel-backend] FastAPI app factory, lifespan, SPA mount
│       ├── cli.py                      # [intel-backend] `boresight` CLI (serve, mcp-stdio, ask, search, triage, add-doc, doctor, pack)
│       ├── sdk.py                      # [intel-backend] Zero-server in-process Python SDK (`BoresightKB`)
│       ├── core/                       # [intel-backend] Deterministic corpus & HexBrain-parity+ logic
│       │   ├── __init__.py
│       │   ├── db.py                   # SQLite WAL access, graph cache, FTS5 escaping, negative-bm25 scoring
│       │   ├── taxonomy.py             # Exact 17 classes + OTHER, MENTIONS, 27 TITLE_RULES (load-bearing order!), STATUSES
│       │   ├── defences.py             # 18 protection tags, BYPASS/REFIX, fence-aware passages(), payloads(), refs
│       │   ├── cves.py                 # 100-char ReDoS-safe parseTech(), sameProduct() aliases, looksAffected()
│       │   ├── subdomains.py           # LRU-cached gzipped Chaos subdomain reader
│       │   ├── custom_docs.py          # CRUD & FTS5/vector hooks for user-supplied private pentest notes
│       │   └── tools.py                # 11 HexBrain-parity tools + semantic_search + similar_reports + custom_docs
│       ├── engine/                     # [intel-backend] Native 100% local ASMIE intelligence layer
│       │   ├── __init__.py
│       │   ├── asmie_runtime.py        # ctypes libasmie.so wrapper, HF Rust tokenizer, ctx pool, ASPX prefix cache, JSON/ENUM grammar, .asml LoRA
│       │   ├── embeddings.py           # ONNX INT8 embedder (MiniLM/BGE) + in-RAM Int8 NumPy matrix + tunable RRF hybrid search
│       │   ├── receipts.py             # Hash-chained HMAC-SHA256 receipt ledger & chain verifier
│       │   └── agent.py                # /ask, /agent/run (SSE ReAct), /triage, /v1/chat/completions
│       ├── api/                        # [intel-backend] HTTP/MCP/OpenAI/SSE routers
│       │   ├── __init__.py
│       │   ├── mcp.py                  # POST /api/mcp (HTTP) + reusable JSON-RPC dispatcher for `boresight mcp-stdio`
│       │   ├── openai_compat.py        # /v1/models, /v1/chat/completions (SSE/JSON), /v1/embeddings
│       │   ├── v1.py                   # /api/v1/<tool>, openapi.json, ask, agent/*, semantic_search, similar, triage, docs, receipts, ingest/status, system/health
│       │   └── atlas.py                # /api/{graph,leaves,program-dots,reports,report,bypasses,payloads,cves,cve*,subdomains,chains,search/quick}
│       ├── ingest/                     # [h1-fetcher] Resumable offline corpus fetchers & indexers
│       │   ├── __init__.py
│       │   ├── runner.py               # CLI orchestrator & fetch_runs ledger
│       │   ├── h1_csv.py               # reddelexc/hackerone-reports 15,316-row CSV upsert
│       │   ├── h1_details.py           # Polite resumable hackerone.com/reports/<id>.json fetcher (CF/429 stop-safe, raw_json_gz)
│       │   ├── h1_api.py               # Optional authenticated H1 hacktivity delta fetcher
│       │   ├── indexer.py              # Weakness guess, fence-aware body+summary chunker, 18 defence tags, report_refs, CWE/CVSS synthesis
│       │   └── feeds.py                # PayloadsAllTheThings, CISA KEV, FIRST EPSS, sparse 7-dir Nuclei CVEs, Chaos, logos
│       └── pipeline/                   # [corpus-pipeline] Embeddings, 5-track trainsets, portable pack & ASMIE binary export
│           ├── __init__.py
│           ├── runner.py               # CLI orchestrator (`embed`, `trainset`, `pack`, `verify-pack`, `all`)
│           ├── embed_builder.py        # 6x1T length-sorted ONNX INT8 batch embedder -> report/section/technique/cve/custom_doc embeddings
│           ├── trainset_builder.py     # Duplicate-safe stratified splits -> sft_chat, tool_use_sft, embedding_triplets, cpt_corpus, dpo_pairs + card + manifest
│           ├── pack_exporter.py        # Portable Pack export/verify/import (VACUUM .db + JSONL + raw Int8 matrix + ASMIE examples/19 .bin + SHA-256 manifest)
│           └── lora_guide.py           # Generates reproducible PEFT QLoRA/LoRA -> `.asml` conversion config & script
├── scripts/
│   ├── boresight_ingest.py             # [h1-fetcher] Standalone CLI entry for `boresight.ingest.runner`
│   ├── sync_corpus.sh                  # [h1-fetcher] Resumable full-corpus sync script
│   ├── boresight_pipeline.py           # [corpus-pipeline] Standalone CLI entry for `boresight.pipeline.runner`
│   └── build_knowledge_pack.sh         # [corpus-pipeline] End-to-end embed -> trainset -> portable pack builder
├── frontend/                           # [atlas-ui] Vite + React 19 + TypeScript 5 SPA (compiled to frontend/dist/)
├── tests/                              # [verifier] Unit, schema, MCP/REST/OpenAI parity, SDK, pack integrity, offline UI tests
└── data/                               # Runtime artifacts (gitignored)
    ├── boresight.db                    # Canonical portable SQLite DB
    ├── models/                         # [asmie-researcher — DONE] LLM + ONNX embedders + optional .asml LoRAs
    ├── logos/                          # [h1-fetcher] Local program logos
    ├── subdomains/                     # [h1-fetcher] Gzipped Chaos subdomain lists
    ├── trainset/                       # [corpus-pipeline] 5-track JSONL trainsets + dataset_card.md + manifest.json
    ├── portable/                       # [corpus-pipeline] Self-contained 360° portable KB packs
    └── .receipt_key                    # Auto-generated 32-byte local HMAC key (chmod 0600)
```

---

## 5. 360° Portable & Embeddable Knowledge Base Specification

### 5.1 Surface 1 — In-Process Zero-Server Python SDK (`backend/boresight/sdk.py`)

Any Python script, security agent, or notebook embeds the entire KB directly from a single `.db` file with **zero HTTP server**:

```python
from boresight.sdk import BoresightKB

with BoresightKB("data/boresight.db", embedder_dir="data/models/embedders/all-MiniLM-L6-v2") as kb:
    hits = kb.hybrid_search("bypass SSRF IPv4 allowlist via redirect", scope="sections", limit=8, rrf_k=60, alpha=0.55)
    similar = kb.similar_reports(report_id=341876, limit=5)
    playbook = kb.get_testing_playbook("SSRF", program="Shopify")
    cves = kb.find_cves(["apache 2.4.49", "grafana 8.3.0"])
    kb.add_custom_doc(slug="eng-2026-01", title="Internal OAuth state fixation", content="...", tags=["oauth", "login"])
```

- Supports `readonly=True` (`file:<path>?mode=ro` URI) for concurrent multi-process embedding inside CI, red-team toolkits, or container volumes.
- Vector matrix loads lazily on first semantic call (~43 MiB RAM for full 115K Int8 matrix, `< 15 ms` query time).

### 5.2 Surface 2 — Dual MCP Servers (Stdio + Streamable HTTP)

Both transports share the exact same JSON-RPC 2.0 dispatcher (`backend/boresight/api/mcp.py`), protocol versions `["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]`, prompts (`hunt_program`, `check_finding`), and cryptographic `tool_receipts`:

- **Stdio MCP**: `boresight mcp-stdio [--db data/boresight.db]` — direct drop-in for Claude Code, Cursor, Antigravity, Zed, and local CLI agents (zero open TCP ports!).
- **Streamable HTTP MCP**: `POST /api/mcp` — stateless JSON-RPC 2.0 with `Origin` guard, `64 KiB` body cap, `<= 10` batch cap.
- **14 MCP Read-Only Tools** (canonical `boresight_*` names; `tools/call` also transparently resolves `hexbrain_*` and unprefixed aliases for 100% backwards compatibility):
  1. `boresight_list_classes` — all 18 classes + weaknesses + counts + bounties
  2. `boresight_search_reports` — FTS5 + filters (`topic`, `program`, `min_severity`, `min_bounty`, `status`, `search_writeups`, `sort`, `limit`, `offset`)
  3. `boresight_get_report` — full report + extended H1 metadata (`cvss_score`, `cvss_vector`, `cwe_id`, `original_report_id`, `requests_seen`, `summary`, `writeup`); strictly offline
  4. `boresight_get_testing_playbook` — reproduction-scored reports (`log10(votes+10) * (hasSteps?2:1) * (hasHttpReq?1.3:1)`) + chained classes
  5. `boresight_get_program_history` — top classes, payouts, rejection/informative rates, over-/under-represented classes vs global baseline
  6. `boresight_find_bypasses` — 18 protection categories + passage search (`-bm25 + 0.6*log10(votes+10) + (BYPASS?1.5:0)`) + fix-regression chains (`report_refs`) + PayloadsAllTheThings cross-links
  7. `boresight_find_payloads` — PayloadsAllTheThings topics & extracted code blocks
  8. `boresight_plan_tests` — feature-to-class lift ranking (`n * min(6, lift)^1.2`, optionally hybrid-boosted with semantic hits!)
  9. `boresight_find_cves` — technology/version CVE lookup with 100-char ReDoS-safe `parseTech()`, `sameProduct()` aliases, `looksAffected()`, KEV/EPSS, Nuclei CLI hints
  10. `boresight_get_attack_surface` — Chaos subdomains with explicit `in_scope_guaranteed: false` warning
  11. `boresight_get_cve` — full CVE + KEV/EPSS + Nuclei YAML check
  12. `boresight_semantic_search` *(Boresight upgrade)* — hybrid Dense Int8 + BM25 RRF search across reports, passages, techniques, CVEs, and custom docs (tunable `mode`, `rrf_k`, `alpha`)
  13. `boresight_similar_reports` *(Boresight upgrade)* — cosine nearest-neighbor lookup by `report_id` + duplicate-graph (`original_report_id`) + bypass-chain (`report_refs`) neighborhood
  14. `boresight_search_custom_docs` *(Boresight upgrade)* — hybrid search over user-ingested private pentest notes & internal write-ups

### 5.3 Surface 3 — REST v1, OpenAI-Compatible API & Native ASMIE Intelligence Endpoints

1. **HexBrain-Compatible REST Tools & OpenAPI 3.1**:
   - `GET|POST /api/v1/{tool}` (accepts `<tool>`, `boresight_<tool>`, `hexbrain_<tool>`)
   - `GET /api/v1/openapi.json` (auto-generated OpenAPI 3.1.0 schema)
2. **OpenAI-Compatible Local Endpoints** (lets any external OpenAI SDK/agent point `OPENAI_BASE_URL=http://127.0.0.1:8787/v1` directly at Boresight!):
   - `GET /v1/models` — returns `qwen2.5-coder-3b-instruct`, `boresight-analyst` (RAG-grounded), `all-MiniLM-L6-v2`, `bge-small-en-v1.5`.
   - `POST /v1/chat/completions` — OpenAI chat format (`stream: true|false`) routed through ASMIE v0.4.0 (`boresight-analyst` automatically grounds responses in hybrid KB retrieval; raw model name runs direct bare-metal inference).
   - `POST /v1/embeddings` — OpenAI embeddings format backed by local ONNX INT8 embedder (`384`-dim L2-normalized floats).
3. **Native 100% Local ASMIE Intelligence Endpoints**:
   - `POST /api/v1/semantic_search` (`GET` also supported): `{ query, scope: "all"|"reports"|"sections"|"techniques"|"cves"|"custom_docs", mode: "hybrid"|"semantic"|"lexical", rrf_k: 60, alpha: 0.5, topic?, program?, min_severity?, status?, limit: 10 }` -> fused RRF results + component scores (`rrf`, `semantic`, `bm25`) + HMAC receipt.
   - `GET /api/v1/similar/{report_id}?limit=8`: Cosine nearest neighbors + duplicate-cluster (`original_report_id`) + fix-bypass links (`report_refs`).
   - `POST /api/v1/ask`: Grounded local Q&A (`stream: true|false` SSE `context`, `token`, `done`, `error`), `<untrusted_report_content>` fencing, inline `#report_id` / `CVE-*` citations, `tok/s` telemetry, receipt ID.
   - `POST /api/v1/agent/run`: Multi-step ReAct local analyst with SSE streaming (`session`, `status`, `tool_call`, `tool_result` with hash-chained `receipt_hmac`, `token`, `done`, `error`). Step planning uses **ASMIE `json_mode=True`** constrained decoding (`{"action":"call_tool"|"final_answer","tool":"...","arguments":{...},"rationale":"..."}`) and **74.6× `ASPX` prefix cache**; final synthesis streams live tokens and persists to `agent_sessions` / `agent_messages`.
   - `GET /api/v1/agent/sessions`, `GET /api/v1/agent/sessions/{id}` (includes cryptographic `chain_valid` verification), `DELETE /api/v1/agent/sessions/{id}`, `GET /api/v1/receipts`.
   - `POST /api/v1/triage`: Pre-submission finding triage (`{ title, description, program?, weakness?, severity_claim? }`) -> hybrid nearest-neighbor + rejected-precedent lookup + ASMIE `json_mode=True` structured verdict (`duplicate_risk`, `informative_risk`, `predicted_class`, `predicted_cwe`, `predicted_severity`, `estimated_bounty_usd`, `impact_strengthening_steps[]`, `receipt`).
   - `GET|POST /api/v1/docs`, `DELETE /api/v1/docs/{slug}`: Local custom researcher notes ingestion (immediately FTS5-indexed and embedded into `custom_doc_embeddings`).
   - `GET /api/v1/ingest/status`: Live counts for reports (`total`, `with_body`, `pending_detail`, `not_found_404_410`, `with_cvss`, `with_raw_json_gz`), sections (`body` vs `summary`), techniques, CVEs/KEV/EPSS, custom docs, embedding coverage per table, latest `trainset_builds`, latest `portable_packs`, and `fetch_runs`.
   - `GET /api/v1/system/health`: `offline_mode`, ASMIE `v0.4.0` ISA/threads/pool/model/`ASPX` cache/active `.asml` LoRA status, ONNX embedder & RAM vector matrix stats, SQLite WAL/FTS5 health, uptime.
4. **Atlas & UI Read Endpoints (`/api/*`)**:
   - `GET /api/graph`, `GET /api/leaves`, `GET /api/program-dots`, `GET /api/chains` (cross-class co-occurrence + duplicate/fix-regression attack-chain graph!), `GET /api/reports`, `GET /api/report/{id}`, `GET /api/bypasses`, `GET /api/bypasses/{tag}`, `GET /api/payloads`, `GET /api/payloads/{topic}`, `GET /api/cves`, `GET /api/cve/{id}`, `GET /api/cve-band`, `GET /api/cve-core`, `GET /api/cve-find`, `GET /api/subdomains`, `GET /api/subdomains/download`, `GET /api/search/quick`, `GET /logos/{filename}`.

### 5.4 Surface 4 — CLI (`boresight`)

- `boresight serve [--host 127.0.0.1] [--port 8787] [--lora path.asml]`
- `boresight mcp-stdio [--db data/boresight.db]`
- `boresight ask "<question>" [--program X] [--format md|json]`
- `boresight search "<query>" [--mode hybrid|semantic|lexical] [--format table|json|jsonl|md]`
- `boresight triage --title "..." --desc "..." [--program X] [--format json|md]`
- `boresight add-doc <file.md> [--program X] [--class SSRF] [--tags a,b]`
- `boresight pack export|verify|import <dir>`
- `boresight doctor` (verifies `libasmie.so`, ISA, LLM SHA-256, ONNX embedder SHA-256, SQLite integrity, FTS5 integrity, offline readiness)

### 5.5 Surface 5 — Portable Knowledge Pack (`data/portable/boresight-pack-<stamp>/`)

Zero-lock-in export consumable by Python, Node/TS (`node:sqlite`), C/ASMIE (`examples/19`), Rust, Go, WASM, DuckDB, FAISS, LanceDB, or HuggingFace Datasets:

```text
data/portable/boresight-pack-<stamp>/
├── manifest.json                 # Schema ver, data_at, embedder SHA-256, row counts, SHA-256 of EVERY file
├── boresight.db                  # Standalone VACUUM'd SQLite file (PRAGMA journal_mode=DELETE)
├── jsonl/
│   ├── reports.jsonl.gz          # All H1 reports (structured metadata + summary + body)
│   ├── sections.jsonl.gz         # Fence-aware body+summary passages
│   ├── techniques.jsonl.gz       # PayloadsAllTheThings
│   ├── cves.jsonl.gz             # Nuclei + KEV + EPSS CVEs
│   ├── bypasses.jsonl.gz         # report_tags + report_refs chains
│   └── custom_docs.jsonl.gz      # Optional (excluded by default via --exclude-private for sharing!)
└── vectors/
    ├── reports.i8.bin            # Contiguous row-major int8[N, 384] (zero-copy mmap for C/NumPy/FAISS)
    ├── reports.scales.f32.bin    # Contiguous float32[N] symmetric quantization scales
    ├── reports.ids.json          # Row-index -> report_id mapping
    ├── sections.i8.bin           # Contiguous int8[M, 384]
    ├── sections.scales.f32.bin
    ├── sections.ids.json
    ├── techniques.i8.bin / .scales.f32.bin / .ids.json
    ├── cves.i8.bin / .scales.f32.bin / .ids.json
    └── asmie_rag_v1.bin          # Optional single-file binary matching ASMIE examples/19/local_rag.c layout
```

---

## 6. Comprehensive Trainset Pipeline (`data/trainset/`)

Owned by `corpus-pipeline` (`backend/boresight/pipeline/trainset_builder.py`), turning all fetched HackerOne reports + passages + bypasses + payloads + CVEs into training-ready ML datasets with **strict leakage prevention**:

### 6.1 Deduplication, Quality Filtering & Leakage-Free Stratified Splitting

1. **Duplicate-Cluster Grouping**: Reports linked via `original_report_id`, identical normalized `(program, title)`, or identical `raw_json_sha256`/body prefix hash are grouped into a single cluster ID. An entire duplicate cluster is assigned atomically to `train`, `val`, or `test` — **zero cross-split leakage**.
2. **Stratified Split**: Deterministic (`seed=42`, default `85% train / 7.5% val / 7.5% test`) stratified across the 18 vulnerability classes (`classOf(weakness)`) so rare classes (`MEM`, `CRYPTO`, `SQLI`) maintain proportional representation in `val` and `test`.
3. **Quality Gates**: Strip HTML/tracking-pixel noise, normalize CRLF, enforce minimum character thresholds (`>= 200` chars for SFT/CPT write-ups), flag `summaries[]`-only reports cleanly, and redact obviously malformed empty stubs.

### 6.2 Five Output Tracks

| Track | Files (`data/trainset/<track>_{train,val,test}.jsonl`) | Exact Schema & Purpose |
|---|---|---|
| **1. Security SFT Chat** | `sft_chat_{train,val,test}.jsonl` | OpenAI/ChatML `{"messages": [{"role":"system",...},{"role":"user",...},{"role":"assistant",...}], "task": "...", "report_id": ..., "class_id": ...}`. Covers 5 balanced tasks: (a) triage & CWE/severity classification, (b) feature-to-test-plan & playbook synthesis, (c) defense bypass explanation & payload extraction, (d) root-cause & remediation analysis, (e) CVE verification planning. |
| **2. Grounded Tool-Use SFT** | `tool_use_sft_{train,val,test}.jsonl` | Multi-turn MCP/ReAct trajectories `{"messages": [system, user, assistant(json tool_call), tool(real DB excerpt), ..., assistant(cited answer)], "tools_used": [...]}`. Trains local 1.5B–7B models (and ASMIE `.asml` LoRAs!) to invoke Boresight tools in valid RFC 8259 JSON and cite `#report_id` / `CVE-*` faithfully. |
| **3. Contrastive Embedding Triplets** | `embedding_triplets_{train,val,test}.jsonl` | `{"query": "...", "positive": "...", "hard_negative": "...", "kind": "..."}`. Pairs realistic researcher queries (title, feature phrase, blocked-by description, CVE product/symptom) with ground-truth matching passages/write-ups/techniques and **hard negatives** (same program + different class, or same class + different defense/rejected report) for fine-tuning domain-specific bi-encoders. |
| **4. Continued Pretraining (CPT)** | `cpt_corpus_{train,val,test}.jsonl` | `{"id": "...", "source": "h1|patt|nuclei", "text": "<clean structured Markdown>", "meta": {...}}`. Domain-adaptive pretraining corpus covering every quality-filtered H1 write-up, PayloadsAllTheThings guide, and Nuclei CVE advisory. |
| **5. Preference / DPO Pairs** | `dpo_pairs_{train,val,test}.jsonl` | `{"prompt": "...", "chosen": "...", "rejected": "...", "reason": "..."}`. Contrasts high-signal resolved/high-vote/step-rich/cited answers against `informative`/`not-applicable`/low-signal or ungrounded/hallucinated-citation answers. |

Plus:
- `data/trainset/dataset_card.md`: Dataset statistics, split breakdown, source provenance & licenses (H1 public disclosures, PayloadsAllTheThings MIT, Nuclei Templates MIT, CISA KEV public domain, FIRST EPSS), leakage controls, and a ready-to-run **PEFT LoRA -> ASMIE `.asml`** recipe targeting `Qwen2.5-Coder-3B-Instruct`.
- `data/trainset/manifest.json`: SHA-256 checksums, exact record/byte counts, token estimates, and `meta.data_at` provenance stamp.

---

## 7. Critical Ingestion & Porting Rules (Empirically Verified in `#12`)

Both `h1-fetcher` and `intel-backend` MUST implement these exact rules:

1. **H1 `weakness.id` != MITRE CWE**: Store `weakness.id` in `h1_weakness_id`; never write it into `cwe_id`.
2. **CVSS Synthesis**: Parse `severity.score` -> `cvss_score`; when `severity.metrics` is present, synthesize `CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...` -> `cvss_vector`.
3. **Chunk BOTH `body` AND `summary`**: Filter `summaries[]` by truthy `x.get("content")`; chunk `body` (`origin='body'`) AND `summary` (`origin='summary'`) with a **markdown code-fence-aware** splitter (`<= 1400` chars, min `60` chars, max `40` passages/report) so `# comments` inside fenced blocks never trigger heading splits.
4. **Never Clobber Non-Zero CSV Bounties**: H1 `.json` often omits `bounty_amount`; merge via `COALESCE(NULLIF(excluded.bounty, 0), reports.bounty)` / preserve max nonzero value.
5. **Load-Bearing Regex Order & Sentinel**: Preserve HexBrainAI's exact `CLASSES` order (`SQLI`/`RCE` before `INJ`) and `TITLE_RULES` order; store `""` on no-match in `weakness_guess` and query `COALESCE(weakness, NULLIF(weakness_guess, ''))`. Use Python 3 Unicode `\w` (not JS `\p{L}\p{N}`).
6. **FTS5 & SQL Safety**: Quote every FTS5 token (`"word"`), negate SQLite's negative `bm25()` before adding log-vote bonuses, use `ESCAPE '\'` on all `LIKE` queries, and always upsert via `INSERT ... ON CONFLICT DO UPDATE` (never `INSERT OR REPLACE` on FTS-triggered tables).
7. **Polite H1 Pacing & Challenge Stop**: Default `--gap 700` ms (or bounded 2 polite workers with global token bucket + strict immediate stop on any HTTP `403`, `429`, or non-JSON Cloudflare response — NEVER attempt to bypass/solve anti-bot challenges!). Mark `404`/`410` terminal (`detail_at = now`).
8. **Sparse Nuclei Clone**: Clone ONLY the 7 CVE subdirs (`http/cves`, `network/cves`, `javascript/cves`, `code/cves`, `headless/cves`, `dast/cves`, `websocket/cves` = 5,116 files / 13.0 MiB) with `git clone --depth 1 --filter=blob:none --sparse`.

---

## 8. UI Routes, Radial-Dial Atlas & Local Analyst Workbench

Served as a 100% offline static Vite/React/TS SPA (`frontend/dist/`) with self-hosted WOFF2 fonts and zero external requests:

- `/` — **Interactive Radial-Dial Atlas** (4 views/overlays: **Vulnerabilities**, **Programs**, **CVEs**, **Attack-Chains** co-occurrence & fix-regression web) + toggleable **Local Analyst Drawer** (`A`) + global `Find` modal (`F`/`/` with instant lexical + semantic hits).
- `/analyst` — **Local Intelligence Workbench**: Multi-turn ASMIE v0.4.0 agent, live SSE token stream, collapsible ReAct tool-call & green `HMAC-SHA256` receipt inspector, workflow presets (`Hunt Program`, `Plan Tests`, `Bypass Defense`, `Triage Finding`), session history sidebar, live `tok/s` / `AVX2-FMA` / `.asml` LoRA HUD.
- `/triage` — **Pre-Report Triage Instrument**: Duplicate/informative risk gauges, hybrid nearest neighbors, program rejection profile, bounty quartiles, ASMIE JSON-structured strengthening plan.
- `/browse` — Filterable report table with exact FTS5 / hybrid semantic toggle + **Custom Notes** tab & quick upload drawer.
- `/class/:id`, `/program/:name` (with standalone rotating SVG `SurfaceDial`), `/report/:id` (safe `react-markdown`, CVSS/CWE/duplicate rail, bypass chains, semantic neighbors, "Analyze in Workbench").
- `/bypasses`, `/bypasses/:tag`, `/payloads`, `/payloads/:topic`, `/cves`, `/cve/:id`.
- `/system` — **Bare-Metal, Corpus, Embedding, Trainset & Portable Pack Console**: Live sync progress of 15,316 H1 reports, embedding coverage, trainset split & SHA-256 manifest status, portable pack export status, ASMIE v0.4.0 diagnostics, and cryptographic receipt audit log.

---

## 9. Strict Parallel Worker File-Ownership Map

Zero file overlap across all 7 roles:

| Worker | Exclusive Write Scope | Must NOT Touch | Dependencies / Handshakes |
|---|---|---|---|
| **`architect`** *(DONE)* | `docs/BRANDING.md`, `db/schema.sql`, `docs/ARCHITECTURE.md` | `asmie/**`, `data/**`, code | Canonical contract for all peers. |
| **`asmie-researcher`** *(DONE)* | `asmie/**`, `data/models/**` | `docs/**`, `db/**`, `backend/**`, `frontend/**`, `scripts/**`, `tests/**` | Delivered `libasmie.so` v0.4.0, `Qwen2.5-Coder-3B Q4_0`, HF tokenizer, `all-MiniLM-L6-v2` + `bge-small` INT8 ONNX. |
| **`h1-fetcher`** | `backend/boresight/ingest/**`, `scripts/boresight_ingest.py`, `scripts/sync_corpus.sh`, `data/logos/**`, `data/subdomains/**`, H1/feed rows in `data/boresight.db` | `asmie/**`, `db/schema.sql`, `docs/**`, `backend/boresight/{core,engine,api,pipeline}/**`, `backend/boresight/{__init__,config,main,cli,sdk}.py`, `frontend/**`, `tests/**` | Initializes `data/boresight.db` from `db/schema.sql`; ingests 15,316 H1 CSV + polite resumable `.json` + PATT + KEV + EPSS + sparse 7-dir Nuclei CVEs + fence-aware body+summary indexer. |
| **`corpus-pipeline`** | `backend/boresight/pipeline/**`, `scripts/boresight_pipeline.py`, `scripts/build_knowledge_pack.sh`, `data/trainset/**`, `data/portable/**`, embedding & build-ledger rows (`embedding_meta`, `*_embeddings`, `trainset_builds`, `portable_packs`) in `data/boresight.db` | `asmie/**`, `db/schema.sql`, `docs/**`, `backend/boresight/{core,engine,api,ingest}/**`, `backend/boresight/{__init__,config,main,cli,sdk}.py`, `frontend/**`, `tests/**` | Runs 6×1T ONNX INT8 batch embedding pipeline, generates 5-track leakage-free trainsets + PEFT-to-`.asml` guide, exports & verifies 360° Portable Knowledge Packs (including ASMIE `examples/19` raw Int8 binary matrix). |
| **`intel-backend`** | `pyproject.toml`, `backend/boresight/__init__.py`, `backend/boresight/{config,main,cli,sdk}.py`, `backend/boresight/core/**`, `backend/boresight/engine/**`, `backend/boresight/api/**` | `asmie/**`, `db/schema.sql`, `docs/**`, `backend/boresight/{ingest,pipeline}/**`, `scripts/**`, `frontend/**`, `tests/**`, `data/models/**` | Implements `BoresightKB` SDK, Stdio+HTTP MCP, OpenAI `/v1/*`, REST tools, ASMIE v0.4.0 runtime (`threads=6`, `kv_dtype=i8`, HF tokenizer, `ASPX` prefix cache, JSON/ENUM grammar, `.asml` LoRA), hybrid RRF search, ReAct agent, triage, custom docs, static SPA mount. |
| **`atlas-ui`** | `frontend/**` (incl. `frontend/public/fonts/**` & `frontend/dist/**`) | `asmie/**`, `db/**`, `docs/**`, `backend/**`, `scripts/**`, `tests/**`, `data/**` | Builds 100% offline Vite/React/TS SPA: 4-view radial-dial atlas, Analyst Workbench, Triage, Custom Docs, System/Trainset/Pack Console. |
| **`verifier`** | `tests/**`, `docs/VERIFICATION.md` | All production code & `data/models/**` | Verifies schema/FTS5, SDK, Stdio+HTTP MCP, OpenAI+REST APIs, live ASMIE inference + HMAC receipts, trainset split leakage/hashes, portable pack `verify`, and zero-network UI audit. |
