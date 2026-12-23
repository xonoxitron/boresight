# Boresight: Verified Hardware Benchmarks, Latency & Footprint Report

> **Status:** 100% Real Hardware Measurements (Zero Synthetic Estimates)
> **Version:** Boresight `v0.2.0` · ASMIE `v0.4.0` (`8bf2c1b`) · Corpus `15,316` H1 + `11` Lateral Feeds + `6,354` CVEs + `74,840` Int8 Vectors
> **Reproduce Commands:** `bash examples/run_all_smoke.sh`, `.venv/bin/python -m pytest -v tests/`, `cargo run --release --offline --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml --target-dir /tmp/boresight-rust-arag`, `.venv/bin/python examples/09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py`, `.venv/bin/python examples/09_bare_metal_asmie/02_constrained_json_and_enum.py`, `.venv/bin/python examples/09_bare_metal_asmie/03_swap_onnx_embedders.py`, `make -C examples/07_portable_360_embed run`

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
| **18-Class `AsmieGrammar.enum(CLASS_ORDER)`** | Unconstrained classification | **`6 / 6` (100% closed-set + exact match)** | `915 - 1,809 ms` per report across `#341876` (`SSRF`), `#827052` (`TRAV`), `#470520` (`MEM`), `#737140` (`INJ`), `#921780` (`AUTH`), `#403417` (`RCE`) |

*For ASMIE's underlying x86-64 AVX2/FMA microkernel roofline proofs (`2.39x` OpenBLAS FP32 GEMM, `692.5 GFLOP/s` BitNet LUT, `10.24x` TurboQuant 3-bit KV), see [`asmie/docs/BENCHMARKS.md`](https://github.com/xonoxitron/asmie/blob/v0.4.0/docs/BENCHMARKS.md).*

---

## 3. Offline ONNX INT8 Embedding Engine Benchmarks

Both 384-dimensional quantized ONNX embedders are provisioned offline under `data/models/embedders/` (`58 MiB` combined) and benchmarked against real HackerOne + lateral infosec security triplets (`03_swap_onnx_embedders.py`, `03_finetune_embedder_recipe.py`, `#14`):

| Embedder | On-Disk Size | Dim | Short Query (~35 tok) | Batch Throughput (Long Passages) | 80-Triplet Test Acc (`Delta`) | Int8 Max Cos Err | Notes |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: | :--- |
| **`all-MiniLM-L6-v2` (INT8 ONNX, mean+L2)** *(DEFAULT)* | `22 MiB` | `384` | **`3.67 ms/q`** (`221.4/s` burst) | **`37.0 - 49.9 docs/s`** (`46.7/s` bulk) | **`98.8%`** (`+0.3869`) | **`0.00078`** | `96.7%` (`+0.3598`) across all `11,439` triplets; no query prefix required |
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
| **Node.js `v25.2.1` (`node_sqlite_and_vectors.mjs`, `Int8Array`)** | **0** (`node:sqlite`) | **`14.47 ms`** | **`1.06M vec/s`** | `node:sqlite` FTS5 BM25: **`2.52 ms`** · 23/23 pack SHA-256: `1,279.6 ms` |

- **Cross-Runtime Numerical Parity**: Cosine scores are bit-identical across Rust, C99, Go, and Node.js (`0.000000` / `< 1e-6` delta); max quantization discrepancy `|cos_norm - cos_scale| = 0.00075` (`< 0.001` vs FP32).

---

## 5. SQLite FTS5, Hybrid RRF & Local API Retrieval Latencies

Measured on the 100%-complete `data/boresight.db` (`294.97 MiB`, `15,316` H1 reports, `43,082` passages, `10,088` lateral techniques across 11 sources, `6,354` CVEs, `433,428` `cve_map`, `74,840` Int8 vectors):

| Operation | Warm Latency | Cold / Notes | Scope |
| :--- | ---: | :--- | :--- |
| **ReDoS Guard (`parse_tech`, 50,000-char payload)** | **`< 1 ms`** | Hard 100-char cap | Input parser hardening |
| **`node:sqlite` FTS5 BM25 (Standalone Pack DB)** | **`2.52 ms`** | `journal_mode=DELETE` | `15,316` reports |
| **SQLite FTS5 Lexical Search (`search_reports`)** | **`3.87 ms`** | `PRAGMA journal_mode=WAL` | `15,316` reports |
| **Stack CVE Lookup (`find_cves`, 2 technologies)** | **`5.70 ms`** | Version + KEV + EPSS + Nuclei | `6,354` CVEs + `433,428` `cve_map` |
| **Command Deck Semantic Map (`/api/semantic-map`)** | **`15.28 ms`** | `883.0 ms` cold exact 2D PCA + `tanh` (`0` boundary-wall pts; `674 KiB` gz) | `18,972` pts (`15,316` H1 + `1,793` lateral + `1,863` KEV) + 18 clusters |
| **Optical Starburst Neighbors (`/api/semantic-neighbors/{id}`)** | **`85.36 ms`** | H1 Int8 cosine top-10 + 6 cross-domain lateral sources | `15,316` reports + `10,088` lateral vectors |
| **Program Matrix (`/api/program-matrix`) / CVE Matrix (`/api/cve-matrix`)** | **`35.49 ms`** · **`46.77 ms`** | Cold `594.7 ms` / `167.8 ms`; cached via `meta.data_at` | `430` programs · `6,354` CVEs (`1,863` KEV, `5,111` checks) |
| **Radial Atlas Graph (`kb.graph()`)** | **`25.14 ms`** | `21.8 s` cold full scan (invalidated via `meta.data_at`) | `15,316` reports + `433,428` CVEs |
| **Source-Filtered Lateral Hybrid (`MITRE-ATTACK`)** | **`34.60 ms`** | `36 ms` Stdio MCP (`OWASP-CheatSheets`) · `115 ms` HTTP MCP (`SigmaHQ`) | `10,088` lateral vectors |
| **Hybrid Int8 + BM25 RRF (`reports`)** | **`51.70 ms`** | `426.9 ms` cold vector matrix load | `15,316 × 384d` Int8 + FTS5 |
| **Hybrid Int8 + BM25 RRF (`scope="all"`)** | **`209.90 ms`** | `713.9 ms` cold load across all 4 tables | All **`74,840`** Int8 vectors + 4 FTS5 tables |
| **Ollama `/api/embed` (`all-minilm-l6-v2:int8`)** | **`4.89 ms`** | `211.5 ms` cold single / `245.4 ms` 6-text batch (`+0.4990` cos #1) | 384d INT8 ONNX HTTP |
| **Feature Test Planner (`plan_tests`)** | **`230.40 ms`** | Statistical lift across full write-ups | `43,082` passages |

---

## 6. Exact Disk, RAM & Pipeline Build Footprint

### 6.1 Steady-State Disk Footprint (`~2.8 GiB` Total)

| Artifact / Directory | Measured Disk Size | Exact Contents |
| :--- | ---: | :--- |
| `data/models/` | **`2.0 GiB`** | `qwen2.5-coder-3b-instruct-q4_0.gguf` (`1.86 GiB`) + HF tokenizer (`6.8 MiB`) + `all-MiniLM-L6-v2` (`22 MiB`) + `bge-small-en-v1.5` (`33 MiB`) |
| `data/portable/latest/` | **`372 MiB`** (`389,092,242 B`) | `23/23` SHA-256 verified pack: `VACUUM`'d `boresight.db` (`303,476,736 B`), `jsonl/*.jsonl.gz`, raw Int8 matrices, `vectors/asmie_rag_v1.bin` (`29,936,744 B`) |
| `data/boresight.db` | **`295 MiB`** (`294.97 MiB`) | Live WAL SQLite DB: 100% H1 + 11 lateral sources + CVEs + 6× FTS5 + `74,840` Int8 vectors |
| `data/trainset/` | **`111 MiB`** | `60,380` leakage-free records across 5 tracks × 3 splits + `manifest.json` + `dataset_card.md` + `train_lora_to_asml.py` |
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
| **60K Trainset SHA-256 & 6-Check Zero-Leakage Audit** | **`1.52 s`** | `18/18` SHA-256 (`110.0 MiB` in `400 ms`), `0` leaks (`01_inspect_and_audit_trainset.py`) |
| **Offline Corpus Parity & Analytics (`corpus_analytics.py`)** | **`2.18 s`** | Exact `JSONL.gz == boresight.db == manifest.json` parity |
| **11,439-Triplet Audit + MiniLM Baseline (`03_finetune_embedder_recipe.py`)** | **`4.16 s`** | `0` malformed triplets, `0` leaks, `96.7%` acc |
| **ASMIE `v0.4.0` CTest Suite (`8/8` suites)** | **`9.32 s`** | `test_kernels`, `test_frontier`, `test_nano`, `test_fuzz_security`, `test_isa_parity`, `test_formats`, `test_runtime`, `test_diff_fuzz` |
| **Portable Knowledge Pack Export (`372 MiB`, `23` files)** | **`18.5 s`** | `VACUUM` + `DELETE` mode + `jsonl.gz` + `ARAG v1` + SHA-256 manifest |
| **5-Track 60,380-Record Trainset Generation** | **`27.8 s`** | Union-Find cluster splitting + 5-way leakage audit (`passed=true`) |
| **Full `pytest` End-to-End & Deep QA Suite (`44/44` tests)** | **`572.7 s`** | Includes live ASMIE Q4_0, Ollama/Anthropic SSE, 18 adversarial fuzzing tests, Playwright Chrome across 5 lenses + 13 routes at 1440x900 & 1024x768, 60K JSONL, and 74.8K `ARAG v1` |

---

## 7. Reproducing Every Measurement

```bash
# 1. Fast deterministic offline smoke suite across examples 01_-10_ (Rust, C99, Go, Node 25, Python SDK, CLI, MCP, scanner & ecosystem bridges, Docker/CI, trainset, embedders)
bash examples/run_all_smoke.sh

# 2. Direct ASMIE v0.4.0 ASPX prefix cache, constrained JSON/ENUM FSM, and ONNX embedder benchmarks
.venv/bin/python examples/09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py
.venv/bin/python examples/09_bare_metal_asmie/02_constrained_json_and_enum.py
.venv/bin/python examples/09_bare_metal_asmie/03_swap_onnx_embedders.py
.venv/bin/python examples/08_trainset_and_lora/04_asmie_lora_hotswap_demo.py

# 3. Cross-language ARAG v1 Int8 vector benchmarks (Rust, C99, Go, Node 25)
cargo run --release --offline --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml --target-dir /tmp/boresight-rust-arag
make -C examples/07_portable_360_embed run && make -C examples/07_portable_360_embed clean
go run examples/07_portable_360_embed/go_arag_reader.go
node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs

# 4. Full independent verification & deep QA suite (schema, 0-leakage, pack, SDK, MCP, OpenAI/Ollama/Anthropic, Command Deck, live ASMIE, Playwright UI)
.venv/bin/python -m pytest -v tests/
```
