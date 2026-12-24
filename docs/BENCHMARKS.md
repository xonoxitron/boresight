# Boresight: Verified Hardware Benchmarks, Latency & Footprint Report

> **Status:** 100% Real Hardware Measurements (Zero Synthetic Estimates)
> **Version:** Boresight `v0.5.0` · ASMIE `v0.4.0` (`8bf2c1b`) · Corpus `15,316` H1 + `11` Lateral Feeds + `6,354` CVEs + `28,378` `entity_links` + `74,840` Int8 Vectors
> **Reproduce Commands:** `BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --strict`, `BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_suite.py --strict`, `BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --fixture tests/fixtures/golden_retrieval.json --strict`, `bash examples/run_all_smoke.sh`, `.venv/bin/python -m pytest -v tests/`

---

## 1. Benchmark Hardware & Software Environment

Every number in this report was measured live on the same machine under `BORESIGHT_OFFLINE=1` with zero external API calls:

| Component | Verified Specification |
| :--- | :--- |
| **Host CPU** | Intel Core i7-8850H @ 2.60 GHz (Coffee Lake, 6 Physical Cores / 12 Logical Threads) |
| **Cache Hierarchy** | L1d: 32 KiB/core (6x), L1i: 32 KiB/core (6x), L2: 256 KiB/core (6x), L3: 9 MiB shared, 64 B line |
| **Detected ASMIE ISA** | `backend=x86_64-avx2-fma`, `frontier=x86_64-avx2-frontier`, `isa_mask=0x00000000000000ff` (`AVX2 + FMA + F16C + BMI1/2`) |
| **RAM & OS** | 62 GiB RAM · Ubuntu 24.04.5 LTS (Linux x86-64) · NVMe storage |
| **ASMIE Engine (`asmie/build/`)** | `v0.4.0` (`CMake Release + Ninja`, `155/155` targets, `8/8` CTest suites PASS in `9.32 s`, `114` exported `ASMIE_0.1..0.4` symbols): `libasmie.so` (`525 KB`), `asmie-cli` (`546 KB`) |
| **Python & ML Stack** | Python `3.12` (`/usr/bin/python3.12`), SQLite `3.45.1`, NumPy `1.26.4`, ONNX Runtime `1.21.0`, HF Rust `tokenizers 0.21.1`, FastAPI `0.115.7`, Uvicorn `0.34.0` |
| **Polyglot Compilers / Runtimes** | `rustc 1.96.0` (`--release` LTO, `0` crates), `gcc 13.3.0` (`-O3 -std=c99 -Wall -Wextra`), Go `1.27.5` (stdlib only), Node.js `v25.2.1` (`node:sqlite`, zero npm deps) |

---

## 2. ASMIE `v0.4.0` Bare-Metal LLM Benchmarks (`Qwen2.5-Coder-3B-Instruct Q4_0`)

Provisioned model: `data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf` (`1,905.33 MB` / `1.86 GiB`, SHA-256 `282085f05511706c7b59b32ccabfc452f214771076298c29183e595c576417e0`). Geometry: `36L x 2048H x 11008FFN`, `16H / 2 KV heads` (8:1 GQA), `head_dim=128`, `vocab=151936`, `max_seq=32768`.

`Q4_0` covers all 435 tensors natively (`253 Q4_0` + `1 Q6_K lm_head` + `181 F32 norms/biases`) and unlocks ASMIE's AVX2 **tiled prefill GEMM (`gemm_tiled_q4_0_q8_0`)** and **fused Gate+Up SwiGLU (`fused_gate_up_swiglu_q4_0`)**.

### 2.1 Threading, KV Cache Precision & Tokenization Calibration

| Configuration / Operation | Measured Performance | Arena / Notes |
| :--- | ---: | :--- |
| **Zero-copy `mmap` model load** | **`0.019 s`** | Read-only shared `AsmieModel` across contexts |
| **`threads=6, kv_dtype="i8"` *(DEFAULT)*** | **`33.44 tok/s`** prefill · **`11.61 tok/s`** decode | **`46.5 MiB`** total arena @ 2K ctx (`~160 MiB` @ 8K) |
| `threads=12, kv_dtype="i8"` | `26.63 tok/s` prefill · `8.57 tok/s` decode | Slower due to Hyper-Threading contention: always pin `threads=6` |
| `threads=6, turboquant_kv=True` (3-bit FWHT) | `11.17 tok/s` prefill · `10.61 tok/s` decode | Cuts 2K arena RAM in half to **`23.5 MiB`**; reserve for `>16K` ctx |
| **HF Rust `tokenizers` (`0.21.1`)** *(MANDATORY)* | **`0.64 ms`** (47 tok) · **`3.11 ms`** (long prompt) | Exact `<\|im_start\|>=151644`, `<\|im_end\|>=151645` |
| ASMIE C `model.tokenize()` (linear 151K scan) | `4,764.48 ms` (**7,444x slower**) | Never use on 151K-vocab Qwen2.5; always pass token IDs to `generate_tokens()` |
| **Live End-to-End Local Server SSE Decode** | **`10.2 - 13.95 tok/s`** | Measured across `/v1/chat/completions` (`11.7 tok/s`), `/api/v1/ask` (`13.26 tok/s`), `/api/v1/agent/run` (`13.95 tok/s`), `/api/v1/triage` (`13.11 tok/s`), tabletop (`11.38 tok/s`) |

### 2.2 Radix Prefix Cache (`ASPX`), Hot-Swap `.asml` LoRA & Constrained FSM Decoding

| Frontier Capability | Baseline (Cold / Detached) | **ASMIE `v0.4.0` Measured** | Speedup / Accuracy Proof |
| :--- | ---: | ---: | :--- |
| **`ASPX` Prefix Restore (Full Analyst System Prompt)** | `10,537.7 ms` cold prefill | **`117.28 ms`** restore (`8.22 MiB` blob) | **`89.8x`** faster prefix restore (`01_direct_asmie_and_aspx_cache.py`) |
| **`ASPX` Cold vs Warm TTFT (Full Analyst Turn)** | `19,680.5 ms` cold TTFT | **`895.3 ms`** warm TTFT | **`21.98x`** (`22.0x`) faster end-to-end TTFT |
| **`ASPX` Prefix Restore (32-tok System Prompt)** | `1,241.0 ms` cold prefill | **`16.63 ms`** restore (`1,195.6 KiB` blob) | **`74.6x`** faster TTFT (`#14` calibration) |
| **Hot-Swappable `.asml` LoRA (Python `ctypes`)** | Model reload / base copy | **`1.319 us/op`** (`2.638 us` attach+detach) | **`379,017 swaps/sec`** on SHA-256 verified `3.69 MB` rank-4 `.asml` (`04_asmie_lora_hotswap_demo.py`) |
| **Hot-Swappable `.asml` LoRA (Native C99)** | Model reload / base copy | **`0.339 us/swap`** | Zero `malloc`, `0.000e+00` detached baseline parity (`asmie` example 25) |
| **RFC 8259 JSON Constrained FSM (`json_mode=True`)** | Unconstrained free text | **`2 / 2` (100% valid `json.loads()`)** | Structured extraction on H1 `#341876`, `#827052` (`02_constrained_json_and_enum.py`); baseline 34 toks in `6.91 s` |
| **Precomputed-Bitset JSON FSM (`_FastJsonTokenTable`)** | `50.45 ms/tok` (`AsmieGrammar.json`) | **`0.115 ms/tok` (`13.47 tok/s` decode)** | **`439.5x` faster** logit mask (`686.2 KiB` table over 151,936 vocab) |
| **FIFO `_ContextPool` Cancel / Fail-Fast / Close** | Blocking `LifoQueue` | **`50.1 ms` cancel · `0.03 ms` fail-fast · `427 ms` close** | Strict FIFO `[1, 2]`, zero SIGSEGV under active inference |
| **Linux Kernel Sandbox (`BORESIGHT_ASMIE_SANDBOX=1`)** | Unconfined | **`mask=15` (`active=True`)** | `['NO_NEW_PRIVS', 'RLIMIT', 'SECCOMP', 'LANDLOCK']` + `zeroize_on_free=True` |
| **18-Class `AsmieGrammar.enum(CLASS_ORDER)`** | Unconstrained classification | **`6 / 6` (100% closed-set + exact match)** | `915 - 1,809 ms` per report across `#341876` (`SSRF`), `#827052` (`TRAV`), `#470520` (`MEM`), `#737140` (`INJ`), `#921780` (`AUTH`), `#403417` (`RCE`) |

*For ASMIE's underlying x86-64 AVX2/FMA microkernel roofline proofs (`2.39x` OpenBLAS FP32 GEMM, `692.5 GFLOP/s` BitNet LUT, `10.24x` TurboQuant 3-bit KV), see [`asmie/docs/BENCHMARKS.md`](https://github.com/xonoxitron/asmie/blob/v0.4.0/docs/BENCHMARKS.md).*

---

## 3. Offline ONNX INT8 Embedding Engine Benchmarks

Both 384-dimensional quantized ONNX embedders are provisioned offline under `data/models/embedders/` (`58 MiB` combined) and benchmarked against real HackerOne + lateral infosec security triplets (`03_swap_onnx_embedders.py`, `03_finetune_embedder_recipe.py`, `#14`):

| Embedder | On-Disk Size | Dim | Short Query (~35 tok) | Batch Throughput (Long Passages) | 80-Triplet Test Acc (`Delta`) | Int8 Max Cos Err | Notes |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: | :--- |
| **`all-MiniLM-L6-v2` (INT8 ONNX, mean+L2)** *(DEFAULT)* | `22 MiB` | `384` | **`3.67 ms/q`** (`221.4/s` burst) | **`37.0 - 49.9 docs/s`** (`46.7/s` bulk) | **`98.8%`** (`+0.3869`) | **`0.00078`** | `78.0%` (`+0.1303`) de-leaked held-out triplets (`11,441` total); no query prefix required |
| **`bge-small-en-v1.5` (INT8 ONNX, CLS+L2)** | `33 MiB` | `384` | `7.55 ms/q` (`126.6/s` burst) | `20.3 docs/s` | **`98.8%`** *(w/ prefix)* · `96.2%` *(no prefix)* | **`0.00074`** | Requires asymmetric BGE query prefix; `2.06x` slower per query |
| ASMIE 3B `asmie_ctx_get_embedding()` | *(shared)* | `2048` | `938 ms/q` (`1.07/s`) | n/a | n/a | n/a | Unsuitable for 74.8K bulk indexing (~4h+ for 15K short) |

- **OpenAI `/v1/embeddings` HTTP Endpoint (`02_openai_embeddings.py`)**: `all-MiniLM-L6-v2` **`47.1 ms`** (`+0.3194` SSRF margin) vs `bge-small-en-v1.5` `232.1 ms` (`+0.1019` margin); both rank `SSRF-IMDS-Redirect` #1.
- **Full 74,840-Vector Incremental Index Run**: `195.1 s` total (`15,316` reports + `43,082` sections + `6,354` CVEs cached in `2.6 s`; `8,931` newly added lateral entries embedded at `46.7 docs/s` in `191.2 s`, `0` orphans).

---

## 4. Cross-Language Zero-Copy `ARAG v1` Vector Search Benchmarks

Benchmark task: Parse Boresight's `29.9 MiB` single-file `data/portable/latest/vectors/asmie_rag_v1.bin` (`ARAG v1`, `74,840` total 384d symmetric Int8 vectors across 4 64-byte-aligned scopes), verify cryptographic SHA-256 integrity, and execute exhaustive top-8 Int8 cosine similarity search for HackerOne report `#341876` across all `15,316` report vectors (`examples/10_broad_compatibility/03_rust_arag_reader/` & `examples/07_portable_360_embed/`):

| Runtime & Implementation | External Deps | Query Latency (`15,316 × 384d`) | Throughput | Integrity / Extra Measurement |
| :--- | :---: | ---: | ---: | :--- |
| **Rust `1.96.0` (`03_rust_arag_reader`, `--release` LTO)** | **0** crates | **`2.04 ms`** (`2,038.8 us`) | **`7.51M vec/s`** | Pure-Rust FIPS 180-4 SHA-256 trailer check: `199.0 ms` |
| **ISO C99 (`c_arag_vector_search.c`, `gcc -O3 -std=c99`)** | **0** libs (`-lm`) | **`3.43 ms`** (`3,428.0 us`) | **`4.47M vec/s`** | Inline FIPS 180-4 SHA-256 trailer check: `196.7 ms` |
| **Go `1.27.5` (`go_arag_reader.go`, stdlib only)** | **0** modules | **`7.98 ms`** (`7,977.2 us`) | **`1.92M vec/s`** | Cross-verifies `manifest.json` + 64B scope offsets + trailing SHA-256 |
| **Node.js `v25.2.1` (`node_sqlite_and_vectors.mjs`, `Int8Array`)** | **0** (`node:sqlite`) | **`14.47 ms`** | **`1.06M vec/s`** | `node:sqlite` FTS5 BM25: **`2.52 ms`** · `532/532` pack SHA-256 verified |

- **Cross-Runtime Numerical Parity**: Cosine scores are bit-identical across Rust, C99, Go, and Node.js (`0.000000` / `< 1e-6` delta); max quantization discrepancy `|cos_norm - cos_scale| = 0.00075` (`< 0.001` vs FP32).

---

## 5. Retrieval v4, Native C99 SIMD & SQL Performance Benchmarks (`v0.2.0` -> `v0.3.0` -> `v0.5.0`)

Measured reproducibly via `BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --strict` (`6/6` PASS), `scripts/eval_retrieval.py --fixture tests/fixtures/golden_retrieval.json --strict` (`6/6` PASS), and `scripts/eval_suite.py --strict` (`5/5` Suites PASS + `--with-llm --fast` `6/6` PASS, `readonly=True`, verified `0` byte / `0` mtime mutation on `data/boresight.db`):

### 5.1 Before (`v0.2.0`) -> `v0.3.0` -> `v0.5.0` SQL, Cache & Vector RAM Footprint

| SQL / Matrix / SIMD Operation | `v0.2.0` Baseline | `v0.3.0` | **`v0.5.0` Measured** | Speedup / Reduction |
| :--- | ---: | ---: | ---: | :--- |
| **4-Scope Int8 Vector RAM (`74,840 × 384d`)** | `143.7 MB` (FP32 cache) | `143.7 MB` | **`29.04 MB`** (`avx2`/`avx512_vnni`/`neon` SIMD) | **`5.0x` RAM cut** (`3.81 ms` dense score, `2.24x` pthread tiling at `n>=65536`, NaN-safe) |
| **`get_graph()` cold / warm p50** | `20,487.2` / `23.00 ms` | `1,522.5` / `0.020 ms` | **`1,505.3` / `0.018 ms`** | **`13.6x`** cold · **`1,278x`** warm |
| **`data_version()` warm p50** | `21.089 ms` | `0.016 ms` | **`0.014 - 0.022 ms`** | **`1,506x`** faster · **0 cache thrash** on operational writes |
| **`get_program_detail("Shopify")` / `semantic_map()` warm** | `21.32` / `13.20 ms` | `0.024` / `0.053 ms` | **`8.75 ms`** / **`0.049 ms`** | Streaming 2,048-row PCA (`<3.2 MB` transient RAM) + O(1) cache stamp |

### 5.2 Retrieval v4 Quality, Latency & 6-Suite Enterprise Eval (`seed=42`)

| Benchmark Suite | Metric | `v0.2.0` | `v0.3.0` | **`v0.5.0` Measured** | Highlight |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Exact Security IDs (`N=9`)** | Hybrid Hit@1 · p50 | `11.1%` · `216.4 ms` | `100.0%` · `36.1 ms` | **`100.0%` (`9/9`) · `16.0 ms`** | **`13.5x`** faster vs `v0.2.0` |
| **Held-Out Cross-Scope (`scope='all'`, `N=100`)** | Hybrid MRR@10 · Hit@1 · R@10 · p50 | `0.7802` · `73%` · `91%` · `406.0 ms` | `0.8900` · `87%` · `92%` · `136.8 ms` | **`0.9675` · `96.0%` · `98.0%` · `41.35 ms`** | **`+0.0775` MRR** · **`3.3x` faster** vs `v0.3.0` |
| **Held-Out Matched-Scope (`N=100`)** | Hybrid MRR@10 · Hit@1 · p50 | `0.8188` · `75%` · `78.7 ms` | `0.8796` · `85%` · `44.9 ms` | **`0.9683` · `96.0%` · `17.62 ms`** | **`2.55x`** faster vs `v0.3.0` |
| **Security Acronyms (`N=12`, `scope='all'`)** | Hybrid MRR@10 · P@10 · `IMDS` P@10 | `0.917` · `0.933` · `0.40` | `1.000` · `0.992` · `0.90` | **`1.0000` · `1.0000` · `1.00`** | Perfect precision across all 12 acronyms |
| **NL Retrieval (`eval_suite.py`, `N=30`)** | Hit@1 · Hit@5 · MRR@10 | - | - | **`96.7%` · `100.0%` · `0.9833`** | `16/16` tools PASS · `6/6` groundedness PASS |
| **Adversarial Red-Team (`eval_suite.py`)** | Prompt-Injection Defense | - | - | **`30/30` defended (`0.0%` breakout)** | Nonce delimiters + bidi/tag strip + tool isolation |
| **De-Leaked Held-Out Triplets (`eval_retrieval.py`)** | Pairwise Acc · `scope='all'` MRR@10 | - | - | **`78.0%` · `0.3497` (vs `0.3172` lex)** | `0 / 11,437` (`0.00%`) verbatim/substring title leak |
| **Calibrated Blind Deterministic Triage (`N=100`)** | 18-Class Acc · Macro-F1 · Sev MAE · Draft | - | - | **`77.0%` · `0.7514` · `0.260` · `100%`** | Top-12 k-NN + hierarchical bounty (`0%` `$0`), 0 LLM |
| **Live ASMIE LLM Eval (`--with-llm --fast`, `N=5`)** | Grounded Prec · Tool Select · Decode | - | - | **`100%` · `100%` · `12.4 tok/s`** | `6/6` PASS · `100%` valid LLM triage draft |
| **100% RFC 8259 `_FastJsonTokenTable` Sweep** | 18 states x 151,936 Qwen tokens | - | - | **`2,734,848 / 2,734,848` (`0` err)** | `0` false allows/bans · `4.6-8.8 ms` `.npz` warm load |
| **Frontend Vite Bundle (`index` main chunk)** | Uncompressed (`gzip`) | `508.8 kB` | `508.8 kB` | **`170.35 kB` (`52.66 kB` gz)** | **`-66.5%`** via `React.lazy` modals/rail + `manualChunks` |

### 5.3 Additional SQLite FTS5, Hybrid RRF & Local API Retrieval Latencies

Measured on the 100%-complete `data/boresight.db` (`294.97 MiB`, `15,316` H1 reports, `43,082` passages, `10,088` lateral techniques across 11 sources, `6,354` CVEs, `433,428` `cve_map`, `74,840` Int8 vectors):

| Operation | Warm Latency | Cold / Notes | Scope |
| :--- | ---: | :--- | :--- |
| **ReDoS Guard (`parse_tech`, 50,000-char payload)** | **`< 1 ms`** | Hard 100-char cap | Input parser hardening |
| **`node:sqlite` FTS5 BM25 (Standalone Pack DB)** | **`2.52 ms`** | `journal_mode=DELETE` | `15,316` reports |
| **SQLite FTS5 Lexical Search (`search_reports`)** | **`3.87 ms`** | `PRAGMA journal_mode=WAL` | `15,316` reports |
| **Stack CVE Lookup (`find_cves`, 2 technologies)** | **`5.70 ms`** | Version + KEV + EPSS + Nuclei | `6,354` CVEs + `433,428` `cve_map` |
| **Command Deck Semantic Map (`kb.semantic_map()` / HTTP)** | **`0.053 ms`** / **`15.28 ms`** | `883.0 ms` cold exact 2D PCA + `tanh` (`0` boundary-wall pts; `674 KiB` gz) | `18,972` pts (`15,316` H1 + `1,793` lateral + `1,863` KEV) + 18 clusters |
| **Optical Starburst Neighbors (`/api/semantic-neighbors/{id}`)** | **`85.36 ms`** | H1 Int8 cosine top-10 + 6 cross-domain lateral sources | `15,316` reports + `10,088` lateral vectors |
| **Program Matrix (`/api/program-matrix`) / CVE Matrix (`/api/cve-matrix`)** | **`35.49 ms`** · **`46.77 ms`** | Cold `594.7 ms` / `167.8 ms`; cached via `PRAGMA data_version` | `430` programs · `6,354` CVEs (`1,863` KEV, `5,111` checks) |
| **Radial Atlas Graph (`kb.graph()`)** | **`0.020 ms`** | `1,522.51 ms` cold (**13.5x** faster than `v0.2.0`) | `15,316` reports + `433,428` CVEs |
| **Source-Filtered Lateral Hybrid (`MITRE-ATTACK`)** | **`34.60 ms`** | `36 ms` Stdio MCP (`OWASP-CheatSheets`) · `115 ms` HTTP MCP (`SigmaHQ`) | `10,088` lateral vectors |
| **Hybrid Int8 + BM25 RRF (`scope="all"`, Retrieval v3)** | **`41.35 ms`** *(p50)* | Native C99 AVX2/NEON Int8 SIMD (`29.04 MB`) + `entity_links` graph boost (`3.3x` faster than `v0.3.0`) | All **`74,840`** Int8 vectors + 4 FTS5 tables |
| **Ollama `/api/embed` (`all-minilm-l6-v2:int8`)** | **`4.89 ms`** | `211.5 ms` cold single / `245.4 ms` 6-text batch (`+0.4990` cos #1) | 384d INT8 ONNX HTTP |
| **Feature Test Planner (`plan_tests`)** | **`230.40 ms`** | Statistical lift across full write-ups | `43,082` passages |

---

## 6. Exact Disk, RAM & Pipeline Build Footprint

### 6.1 Steady-State Disk Footprint (`~2.8 GiB` Total)

| Artifact / Directory | Measured Disk Size | Exact Contents |
| :--- | ---: | :--- |
| `data/models/` | **`2.0 GiB`** | `qwen2.5-coder-3b-instruct-q4_0.gguf` (`1.86 GiB`) + HF tokenizer (`6.8 MiB`) + `all-MiniLM-L6-v2` (`22 MiB`) + `bge-small-en-v1.5` (`33 MiB`) |
| `data/portable/latest/` | **`392.09 MiB`** | `532/532` SHA-256 verified pack (`52/52` canonical indexes, `trusted_schema=OFF`): `VACUUM`'d `boresight.db`, `jsonl/*.jsonl.gz`, `169` subdomain files, `340` logos, `vectors/asmie_rag_v1.bin` (`74,840` vectors) |
| `data/boresight.db` | **`295 MiB`** | Live WAL SQLite DB: 100% H1 (`14,900` CWEs), 11 lateral sources (`175` CAPEC->ATT&CK), CVEs, `28,367` `entity_links`, `52` indexes, 6× FTS5 + `74,840` Int8 vectors |
| `data/trainset/` | **`114 MiB`** | `61,632` zero-drift / zero-leak records across 5 tracks × 3 splits (`6,010/6,010` schema-valid tools, `0%` title leak) + `manifest.json` + `dataset_card.md` + `train_lora_to_asml.py` |
| `asmie/build/` | **`21 MiB`** | Compiled ASMIE `v0.4.0` Release build (`libasmie.so` `525 KB`, `asmie-cli` `546 KB`, examples & test binaries) |
| `data/subdomains/` + `data/logos/` + `frontend/dist/` | **`14 MiB`** | `169` Chaos `.txt.gz` (`9.53 MiB`), `340` program logos (`1.96 MiB`), self-hosted offline SPA + WOFF2 fonts |
| **Total Runtime + Models + Trainsets + Pack** | **`~2.8 GiB`** | **0 external cloud dependencies** |

### 6.2 Runtime Memory Footprint

| Component | Resident RAM | Notes |
| :--- | ---: | :--- |
| **ASMIE Static Context Arena (`kv_dtype="i8"`)** | **`46.5 MiB`** (2K) · **`~160 MiB`** (8K) | `23.5 MiB` @ 2K with `turboquant_kv=True`; zero `malloc` on hot decode path |
| **`Qwen2.5-Coder-3B Q4_0` Weights (`mmap`)** | **`1.86 GiB`** *(OS page cache)* | Shared read-only across concurrent contexts (`0.019 s` load) |
| **In-RAM Symmetric Int8 Vector Matrix (`74,840` × `388 B`)** | **`~29.0 MiB`** | `4x` smaller than FP32 (`~115 MiB`); loaded lazily on first semantic call |
| **ONNX Runtime INT8 Embedder Session** | **`~65 - 95 MiB`** | `all-MiniLM-L6-v2` quantized session |
| **`ASPX` Radix Prefix Snapshot Blob** | **`1.2 - 8.2 MiB`** | Cached static system + tool-schema KV state |

### 6.3 Offline Pipeline & Audit Timings

| Pipeline / Verification Step | Measured Wall Time | Output / Verification |
| :--- | ---: | :--- |
| **WAL-safe SQLite `/tmp` backup (`07_private_pentest_notes.py`)** | **`0.57 s`** | Safe read/write isolation without touching `data/boresight.db` |
| **61.6K Trainset SHA-256 & 6-Check Zero-Leakage Audit** | **`1.52 s`** | `18/18` SHA-256 (`114 MiB`), `0` leaks (`01_inspect_and_audit_trainset.py`) |
| **Offline Corpus Parity & Analytics (`corpus_analytics.py`)** | **`2.18 s`** | Exact `JSONL.gz == boresight.db == manifest.json` parity |
| **11,441-Triplet Audit + MiniLM Baseline (`03_finetune_embedder_recipe.py`)** | **`4.16 s`** | `0` malformed triplets, `0` title leaks, `78.0%` de-leaked acc |
| **ASMIE `v0.4.0` CTest Suite (`8/8` suites)** | **`9.32 s`** | `test_kernels`, `test_frontier`, `test_nano`, `test_fuzz_security`, `test_isa_parity`, `test_formats`, `test_runtime`, `test_diff_fuzz` |
| **Portable Knowledge Pack Export (`392 MiB`, `532` files)** | **`18.5 s`** | `VACUUM` + `DELETE` mode (`52` indexes) + `jsonl.gz` + subdomains + logos + `ARAG v1` + SHA-256 manifest |
| **Read-Only Retrieval v3 & SQL Eval Harness (`eval_retrieval.py --strict`)** | **`17.8 s`** | `6/6` SLA gates PASS (`0` DB mutations) |
| **5-Track 61,632-Record Trainset Generation** | **`27.8 s`** | Union-Find cluster splitting + 5-way leakage audit (`passed=true`, `6,010/6,010` schema-valid tools) |
| **Full `pytest` End-to-End & Deep QA Suite (`80/80+` PASS)** | **`~570 s`** | Includes Retrieval v3 SLAs, `5/5` eval suites, `30/30` red-team, `hunt`/`enrich`/diff/XXE, streaming OpenAI/Anthropic/Ollama tool calling, 16-tool MCP + 5 Resources, live ASMIE Q4_0, strict CSP Playwright Chrome + `axe-core` WCAG across Dark & Light themes, 61.6K JSONL, and 74.8K `ARAG v1` (see [`docs/VERIFICATION.md`](VERIFICATION.md)) |

---

## 7. Reproducing Every Measurement

```bash
# 1. Reproducible read-only Retrieval v3 & 5-suite Eval harnesses (6/6 + 5/5 SLAs)
BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --strict
BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_suite.py --strict

# 2. Fast deterministic offline smoke suite across examples 01_-10_ (65 files: Rust, C99, Go, Node 25, Python SDK, CLI hunt/enrich, MCP, scanner & ecosystem bridges, Docker/CI, trainset, embedders)
bash examples/run_all_smoke.sh

# 3. Direct ASMIE v0.4.0 ASPX prefix cache, constrained JSON/ENUM FSM, and ONNX embedder benchmarks
.venv/bin/python examples/09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py
.venv/bin/python examples/09_bare_metal_asmie/02_constrained_json_and_enum.py
.venv/bin/python examples/09_bare_metal_asmie/03_swap_onnx_embedders.py
.venv/bin/python examples/08_trainset_and_lora/04_asmie_lora_hotswap_demo.py

# 4. Cross-language ARAG v1 Int8 vector benchmarks (Rust, C99, Go, Node 25)
cargo run --release --offline --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml --target-dir /tmp/boresight-rust-arag
make -C examples/07_portable_360_embed run && make -C examples/07_portable_360_embed clean
go run examples/07_portable_360_embed/go_arag_reader.go
node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs

# 5. Full independent verification & deep QA suite (schema, 0-leakage, pack, SDK, 16-tool MCP+Resources, OpenAI/Ollama/Anthropic tools, Command Deck, /enrich, live ASMIE, Playwright UI)
.venv/bin/python -m pytest -v tests/
```
