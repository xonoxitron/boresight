# AGENTS.md: Boresight Engineering & Operational Contract

This file defines the architectural invariants, directory boundaries, binary contracts, and required verification gates for autonomous coding and security agents working on **Boresight** (`v0.7.0`, `https://github.com/xonoxitron/boresight`).

---

## 1. Non-Negotiable Engineering Invariants

1. **Strict Offline Runtime Boundary (`BORESIGHT_OFFLINE=1`)**:
   - Runtime surfaces (`boresight serve [--readonly]`, `boresight mcp-stdio`, `boresight search|hunt|enrich|ask|triage|add-doc|doctor|pack`, `BoresightKB`, and `frontend/dist/`) MUST make **zero outbound network requests** and open **zero outbound sockets**.
   - Never add Google Fonts, remote CDN stylesheets/scripts, or un-neutralized external image URLs to `frontend/`. Self-hosted WOFF2 fonts live under `frontend/public/fonts/`; program logos live under `data/logos/`.
   - External corpus syncs and verified model downloads are strictly confined to explicit offline setup/ingestion commands (`boresight models pull`, `boresight init`, `scripts/boresight_ingest.py`, `scripts/sync_corpus.sh`, `make sync`, `make sync-lateral`).
2. **Native ASMIE v0.5.0 Acceleration & Calibration (`AsmieTokIndex`, `AsmieGrammarCache`, `AsmieRadixCache`, `SpecTree`)**:
   - **NEVER** call `ctx.generate(str)` or `model.tokenize(str)` on `Qwen2.5-Coder-3B-Instruct` (151,936 vocab): ASMIE's legacy C linear-scan tokenizer is 7,444x slower and does not collapse ChatML special tokens.
   - **PREFER** native `ASMIE_0.5` `AsmieTokIndex` (`77,599x` faster C99 BPE) wrapped by `_AsmieSpecialTokenSplitter` (ChatML/Qwen3/Llama3/Gemma3/Phi4 special-token pre-splitting + UTF-8-safe 60 KiB chunking for `ASMIE_TOK_IDX_MAX_INPUT=65536`), with `BORESIGHT_TOKENIZER_BACKEND=auto|asmie|hf` fallback to HuggingFace Rust `tokenizers`.
   - **PREFER** native `AsmieGrammarCache` (`339x` faster XGrammar bitset + `.agrm` CRC32 disk cache + `ff_tokens` fast-forward), native `AsmieRadixCache` (passing `full_ids[:restore_cap]` where `restore_cap <= len(full_ids) - 1`), `generate_speculative_tree` (with explicit `on_token` stop-token interception), `repack_weights` (auto-disabled `<4 GiB` RAM), `FlashAttention-2`, `AdaptiveKvConfig` (auto at `max_seq_len >= 8192`), and `SamplerExt` (DRY/Top-NSigma/DoLa), always clearing `ctx.set_grammar_cache(None)` & `ctx.set_sampler_ext(None)` in `finally:` on pool recycle.
   - Pin optimal CPU defaults: `threads=min(6, max(1, cpu_count // 2))`, `kv_dtype="i8"`, `max_seq_len=4096`, `max_batch_tokens=64`, `kv_sink_len=4`, `use_mmap=True`, `zeroize_on_free=True`. Keep `_FastJsonTokenTable` and `_RadixPrefixCache` intact as graceful v0.4 fallback.
   - Resolve the ASMIE shared library across Linux (`.so`), macOS (`.dylib`), and Windows (`.dll`) via `BORESIGHT_ASMIE_LIB` -> `ASMIE_LIB_PATH` -> `asmie/build/` -> `asmie/build/native/` -> system path.
3. **SQLite WAL & FTS5 Write Contract (`db/schema.sql`)**:
   - All 6 external-content FTS5 tables (`reports_fts`, `sections_fts`, `techniques_fts`, `cves_fts`, `custom_docs_fts`, `bypasses_fts`) use `AFTER INSERT / DELETE / UPDATE` triggers.
   - **ALWAYS** upsert using `INSERT ... ON CONFLICT(...) DO UPDATE SET ...`. **NEVER** use `INSERT OR REPLACE` on FTS5-indexed tables (or rebuild via `INSERT INTO <tbl>_fts(<tbl>_fts) VALUES ('rebuild')` after bulk loads).
   - Negate SQLite's negative `bm25()` scores before adding positive vote/lift bonuses; quote every FTS5 query token (`"word"`); enforce `ESCAPE '\'` on every `LIKE` clause; keep the 100-char ReDoS guard on `parse_tech()`.
   - Preserve exact taxonomy invariants: `h1_weakness_id != cwe_id`, preserve non-zero CSV bounties (`COALESCE(NULLIF(excluded.bounty, 0), reports.bounty)`), chunk BOTH `body` (`origin='body'`) and `summary` (`origin='summary'`) with code-fence tracking, keep all 52 canonical SQLite performance indexes intact, support split `:ro` corpus + writable `BORESIGHT_STATE_DB`, and key `data_version()` / `corpus_version()` strictly on monotonic `meta` stamps (`data_at`, `custom_docs_at`, `embeddings_at`) so operational writes never thrash corpus/vector/graph caches (`0.014 ms`).
   - Preserve Retrieval v4 invariants: exact security-ID fast-path (`CVE-*`, `CWE-*`, `T\d{4}(.\d{3})?`, `CAPEC-*`, `WSTG-*`, `EDB-*`, `#report_id` -> `100%` Hit@1 `9/9`, `16.0 ms`), 20 security acronym expansions (`IMDS P@10 = 1.00`), NaN/FFI-safe native C99 AVX2/AVX-512 VNNI/NEON Int8 SIMD kernel (`29.04 MB` 4-scope RAM, `5.0x` cut, `3.81 ms` dense scoring, `<0.0009` p99 error, pthread tiling at `n>=65536`), `28,378` `entity_links` 1-hop graph boost (incl. active SigmaHQ & Exploit-DB edges + CWE hub quotas), and calibrated cross-scope RRF (`NL Hit@5 100.0%`, `MRR@10 0.9833`, de-leaked pairwise `78.0%`; `scripts/eval_retrieval.py --strict` 6/6 PASS; `scripts/eval_suite.py --strict` 5/5 PASS; `--with-llm --fast` 6/6 PASS).
   - Never mutate `data/boresight.db` in tests or read-only examples: open with `readonly=True` or operate on an isolated `sqlite3.Connection.backup()` snapshot in `/tmp`.
4. **`ARAG v1` Zero-Copy Binary Vector Layout (`vectors/asmie_rag_v1.bin`)**:
   - Little-Endian, 64-byte aligned payloads matching `asmie/examples/19_local_rag_hybrid_search/local_rag.c`:
     - `[0..63]` Header (64 B, `<4sHHIIIIQQQ16s`): `magic="ARAG"`, `version=1`, `header_size=64`, `dim=384`, `n_scopes=4`, `flags` (`bit0=Int8+scale+norm`, `bit1=trailing SHA-256`), `reserved=0`, `total_vectors=74840`, `dir_offset=64`, `data_offset=320`, `model_tag[16]`.
     - `[64 .. 64+64*n_scopes)` Scope Directory (64 B/entry, `<16sQQQQQQ`): `scope_name[16]`, `count`, `ids_offset` (`u64[count]`), `q_offset` (`i8[count*dim]`), `scales_offset` (`f32[count]`), `norms_offset` (`f32[count]`), `reserved=0`.
     - `[data_offset .. EOF-32)` 64-byte-aligned arrays per scope (`reports`, `sections`, `techniques`, `cves`).
     - `[EOF-32 .. EOF)` trailing 32-byte SHA-256 over `[0 .. EOF-32)`.
   - Symmetric Int8 quantization: `scale = max(|v|) / 127.0`, `q = clamp(round(v / scale), -127, 127)`, cosine error `< 0.001` vs FP32.
5. **Security, Prompt-Injection, Strict CSP, Zero-Em-Dash & Secret Hygiene**:
   - Fence all untrusted corpus text inside per-request nonce `<untrusted_data nonce="...">` delimiters, strip invisible Unicode bidi/zero-width chars, and neutralize `<|im_start|>`, `<|im_end|>`, `<|endoftext|>` before LLM prompting across all 7 LLM surfaces (`/api/v1/ask`, `/api/v1/agent/run`, `/api/v1/triage`, `/v1/chat/completions`, Ollama `/api/chat` & `/api/generate`, and Anthropic `/v1/messages`; `30/30` red-team vectors defended).
   - Preserve pure ASGI `_SecurityHeadersMiddleware` (`Content-Security-Policy: default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`, SVG `/logos/*` `sandbox` CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`), zero-CDN `/api/docs` (`docs_url=None`), streaming `_BodyLimitMiddleware`, outer `_PreAuthRateLimitMiddleware` + post-auth `_RateLimitMiddleware`, bounded `/metrics` route templates (`<=256` keys), dedicated `probe_executor` `/readyz`, MCP `2025-06-18` guards (`Origin` `403`, body `> 64 KiB` `413`, batch `> 10` `400`, per-principal 64-session `429` quota, `Mcp-Session-Id` + `DELETE` `204`/`404`), `/api/v1/enrich` `defusedxml` XXE `400` + `_NoAliasSafeLoader` YAML + `10 MiB` `413` caps, `/api/v1/docs` `source_path` traversal `400`, `pack import` zip-slip/tar-slip/symlink/FIFO/zip-bomb/trigger rejection (`PRAGMA trusted_schema = OFF`), Receipt Ledger v3 (`hmac-sha256-v3` + flock keyring + checkpoints), SSE disconnect `cancel_event` propagation (`50.1 ms`), FIFO `_ContextPool` timeout (`503`), unauthenticated `/healthz` + `/readyz` probes, and fail-closed scoped multi-token `BORESIGHT_API_TOKENS` / `BORESIGHT_API_TOKEN` auth (RFC 6750 `401` vs `403`) accepting both `Authorization: Bearer` and `x-api-key`.
   - **ZERO em-dashes (`U+2014`)**, **ZERO personal filesystem paths** (`/home/<user>`, `/Users/<user>`), **zero external CDN URLs** (incl. `/api/docs` & `frontend/dist/`), **`.dockerignore`** required exclusions, **immutable 40-char Action SHA pins**, and exact **24-point version parity** across all tracked manifests (`pyproject.toml`, `__init__.py`, `CHANGELOG.md`, `frontend/package*.json`, `Makefile`, `deploy/*`, `packaging/homebrew/boresight.rb`, `flake.nix`, `action.yml`, `scripts/install.{sh,ps1}`, `SECURITY.md`, `Cargo.toml`, `06_docker_and_ci_quickstart.sh`, and `github_action_enrich_sarif.yml`) - all enforced as hard CI failures by `scripts/check_repo.py`.
   - **NEVER** commit `data/`, `data/.receipt_key`, `.venv/`, `*.db*`, `*.gguf`, `*.onnx`, `*.asml`, `*.aspx`, `*.jsonl`, or `frontend/dist/`.
   - Always use Python 3.12 (`.venv/bin/python`, never pyenv 3.9).

---

## 2. Repository Map & Module Boundaries

| Path | Responsibility |
| :--- | :--- |
| `asmie/` | Git submodule pinned to `https://github.com/xonoxitron/asmie` (`v0.5.0`, `8a2906e`, `libasmie.so.0.5.0`, `asmie-cli`, `bindings/python/asmie.py`) |
| `backend/boresight/config.py` | `BORESIGHT_*` env settings (incl. `BORESIGHT_READONLY`, `BORESIGHT_TOKENIZER_BACKEND`, `BORESIGHT_SPEC_TREE`, `BORESIGHT_MCP_PROFILE`), verified model SHA-256s, embedder presets, `libasmie.so` path resolution |
| `backend/boresight/models.py` | Verified HF model registry (8 profiles: `full`, `default-3b`, `embedder-only`, `bge`, `all`, `edge`, `workstation-7b`, `reranker-minilm`), HTTP Range resume, atomic `.part` swap, strict SHA-256 verify |
| `backend/boresight/cli.py` | `boresight` CLI (22 commands: `init`, `models`, `serve`, `mcp-stdio`, `sync`, `search`, `hunt`, `enrich`, `diff`, `ask`, `triage`, `add-doc`, `doc`, `session`, `receipts`, `engagement`, `export`, `pack`, `backup`, `restore`, `doctor`, `completion`) |
| `backend/boresight/sdk.py` | Zero-server in-process Python SDK (`BoresightKB` & `AsyncBoresightKB`, `readonly=True` safe, incl. `hunt_target()`, `enrich_findings()`, `profile_target()`, `correlate_attack_chain()`, `sync_status()`, `semantic_map()`, `semantic_neighbors()`, `program_matrix()`, `cve_matrix()`) |
| `backend/boresight/core/` | SQLite WAL DB (`db.py`), 18-class taxonomy (`taxonomy.py`), 18 defense tags (`defences.py`), CVE/OSV engine (`cves.py`), Chaos subdomains (`subdomains.py`), private notes (`custom_docs.py`), operator workflows (`workflows.py`: `hunt_target`, `enrich_findings`, `diff_findings`, `profile_target`, `correlate_attack_chain`), ecosystem bridges (`ecosystem.py`), all 20 tools (`tools.py`) |
| `backend/boresight/engine/` | Native ASMIE v0.5.0 `ctypes` runtime (`AsmieTokIndex`, `AsmieGrammarCache`, `AsmieRadixCache`, `SpecTree`, `AdaptiveKV`, `SamplerExt`, `.asml`, disconnect cancellation in `asmie_runtime.py`), ONNX INT8 embedders + Retrieval v4 + C99 AVX2/NEON Int8 SIMD + `entity_links` graph boost + RRF + 2D PCA `tanh` semantic map (`embeddings.py`), hash-chained `HMAC-SHA256` receipts (`receipts.py`), `/ask`, ReAct `/agent/run`, `/triage` + `finding_draft_md` (`agent.py`) |
| `backend/boresight/api/` | Dual Stdio+HTTP MCP (`mcp.py`: 20 tools `--profile full|core` + 5 `boresight://*` resources), OpenAI `/v1/*` w/ streaming tool calling & `SamplerExt` (`openai_compat.py`), Ollama `/api/*` w/ streaming tool calling (`ollama_compat.py`), Anthropic `/v1/messages` + `/count_tokens` w/ tool calling (`anthropic_compat.py`), REST v1 + `/hunt` + `/enrich` + `/profile` + `/correlate` + `/export` + OpenAPI 3.1 (`v1.py`), 5-Lens Command Deck APIs (`atlas.py`) |
| `backend/boresight/ingest/` | Resumable offline corpus syncers (`h1_csv.py`, `h1_details.py`, `h1_api.py`, `indexer.py`, `feeds.py`, `lateral.py`, `runner.py`) + opt-in incremental delta overlay sync (`delta_sync.py`) |
| `backend/boresight/pipeline/` | 6x1T ONNX INT8 embedder builder (`embed_builder.py`), 5-track 0-leak trainsets (`trainset_builder.py`), `ARAG v1` & pack exporter/verifier + safe `.tar.gz`/`.zip` importer (`pack_exporter.py`), PEFT-to-`.asml` guide (`lora_guide.py`) |
| `frontend/` | 100% offline Vite + React + TypeScript 5-Lens Optical Command Deck (`components/deck/`), Interactive Scanner Enricher (`/enrich`), Dark/Light Archival Vellum themes, bidirectional URL deep-linking, & Local Intelligence Workbench SPA |
| `db/schema.sql` | Canonical SQLite WAL schema, 52 performance indexes, 6× external-content FTS5 tables & triggers, vector/receipt/ledger tables |
| `backend/boresight/native/` | Portable C99 AVX2/NEON Int8 SIMD kernel (`boresight_simd.c`, `build_native.py`) eliminating FP32 dense RAM cache with automatic NumPy fallback |
| `scripts/` | Offline sync (`boresight_ingest.py`, `sync_corpus.sh`), pipeline (`boresight_pipeline.py`, `build_knowledge_pack.sh`), cross-platform installers (`install.sh`, `install.ps1`), read-only retrieval/SQL benchmark harness (`eval_retrieval.py`), repo hygiene, version-parity, personal-path & zero-em-dash gate (`check_repo.py`) |
| `examples/` | 65 runnable examples, IDE MCP configs & reusable GitHub Action workflow across `01_`..`10_` (incl. 9-client MCP bootstrap, Ollama, Anthropic, OpenAI/MCP tool calling & resources, pure Rust `ARAG v1`, `defusedxml` Burp/Nuclei/SARIF & schema-validated `xonoxitron` bridges) + `examples/README.md` + `examples/run_all_smoke.sh` |
| `tests/` | Full verification & deep QA suite (`conftest.py`, `test_schema_and_bugfixes.py`, `test_trainset_and_pack.py`, `test_sdk_mcp_api.py`, `test_offline_ui.py`, `test_v02_deep_qa.py`, `test_v03_eval_and_qa.py`, `test_v04_enterprise_qa.py`, `test_v05_zero_defect_qa.py`) |
| `deploy/` & packaging | Hardened multi-stage `Dockerfile`, `internal: true` `docker-compose.yml`, zero-egress `k8s-deployment.yaml`, `IPAddressDeny=any` `systemd` units, `packaging/homebrew/boresight.rb`, `flake.nix`, and composite GitHub Action `action.yml` |
| `assets/` & `docs/` | Dark/light optical reticle SVGs, UI captures, `ARCHITECTURE.md`, `API_REFERENCE.md`, `THREAT_MODEL.md`, `AIRGAPPED_OPERATIONS.md`, `LORA_COOKBOOK.md`, `UPGRADING.md`, `TROUBLESHOOTING.md`, `BENCHMARKS.md`, `VERIFICATION.md`, `BRANDING.md`, `BRAND_AND_SEO.md`, and `docs/schemas/*.v1.json` |
| `skills/boresight/SKILL.md` | Installable Agent Skill (`npx skills add xonoxitron/boresight`) |

---

## 3. CLI & Gate Exit Codes

- **`0`**: Success (all checks green / policy passed).
- **`1`**: Runtime, model/pack SHA-256 verification, SQLite/FTS5 integrity, or missing artifact failure.
- **`2`**: CLI usage/argument error (`argparse`), OR strict CI policy violation in `boresight enrich --fail-on ...` or `examples/02_python_sdk/08_ci_security_gate.py --fail-on ...`.

---

## 4. Required Verification Gates & `make` Commands

Run the relevant subset while iterating and the full battery before any release commit:

```bash
# 1. Inspect available automation targets
make help

# 2. Build & verify ASMIE v0.5.0 submodule (.so/.dylib/.dll + 10/10 CTest), C99 SIMD kernel, and offline SPA
make asmie
make native
make frontend

# 3. Verify bare-metal runtime, models, tokenizer, ONNX embedder, SQLite & 6x FTS5
make doctor
.venv/bin/boresight doctor --fast --json
.venv/bin/boresight doctor --fast --embedder-only --json

# 4. Run offline read-only Retrieval v4, Eval Suite (5/5 + 30-vector red-team) & CI golden fixture gates
make eval-suite
.venv/bin/python scripts/eval_retrieval.py --fixture tests/fixtures/golden_retrieval.json --strict
.venv/bin/python scripts/eval_suite.py --strict

# 5. Run full independent verification, frontend unit tests & deep QA suite
make test
make test-frontend
# Or directly:
.venv/bin/python -m pytest -v tests/

# 6. Run all fast deterministic offline examples across 01_-10_ (65 files)
make test-examples
# Optional extended coverage:
bash examples/run_all_smoke.sh --with-server
bash examples/run_all_smoke.sh --with-llm

# 7. Verify 360-degree Portable Knowledge Pack (532/532 SHA-256 + 52 indexes + SQLite + 6x FTS5 + ARAG v1)
.venv/bin/boresight pack verify data/portable/latest

# 8. Repository hygiene, 24-point version parity, .dockerignore, 40-char Action SHA pins, zero-em-dash U+2014 gate, secret scan, SVG/PNG validation, link & zero-CDN audit
make audit
# Or directly:
python3 scripts/check_repo.py --strict-security --check-frontend-dist
.venv/bin/bandit -r backend/boresight -ll -ii -s B101,B404,B603
```
