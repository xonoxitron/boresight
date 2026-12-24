# AGENTS.md: Boresight Engineering & Operational Contract

This file defines the architectural invariants, directory boundaries, binary contracts, and required verification gates for autonomous coding and security agents working on **Boresight** (`v0.3.0`, `https://github.com/xonoxitron/boresight`).

---

## 1. Non-Negotiable Engineering Invariants

1. **Strict Offline Runtime Boundary (`BORESIGHT_OFFLINE=1`)**:
   - Runtime surfaces (`boresight serve [--readonly]`, `boresight mcp-stdio`, `boresight search|hunt|enrich|ask|triage|add-doc|doctor|pack`, `BoresightKB`, and `frontend/dist/`) MUST make **zero outbound network requests** and open **zero outbound sockets**.
   - Never add Google Fonts, remote CDN stylesheets/scripts, or un-neutralized external image URLs to `frontend/`. Self-hosted WOFF2 fonts live under `frontend/public/fonts/`; program logos live under `data/logos/`.
   - External corpus syncs and verified model downloads are strictly confined to explicit offline setup/ingestion commands (`boresight models pull`, `boresight init`, `scripts/boresight_ingest.py`, `scripts/sync_corpus.sh`, `make sync`, `make sync-lateral`).
2. **Mandatory HF Rust Tokenization & Optimal ASMIE v0.4.0 Calibration**:
   - **NEVER** call `ctx.generate(str)` or `model.tokenize(str)` on `Qwen2.5-Coder-3B-Instruct` (151,936 vocab): ASMIE's built-in C linear-scan tokenizer takes `4,764.48 ms` (**7,444x slower**) and does not collapse ChatML special tokens.
   - **ALWAYS** encode/decode via HuggingFace Rust `tokenizers` (`data/models/llm/qwen2.5-coder-3b-instruct.tokenizer.json`, `0.64 ms`, `<|im_start|>=151644`, `<|im_end|>=151645`) and invoke `ctx.generate_tokens(ids, stop_token_id=151645, ...)` / `ctx.eval_batch(ids, pos0)`.
   - Pin optimal CPU defaults: `threads=6` (physical cores; 12T is slower due to HT contention), `kv_dtype="i8"`, `max_seq_len=4096`, `max_batch_tokens=64`, `kv_sink_len=4`, `use_mmap=True`. Reserve `turboquant_kv=True` (`BORESIGHT_TURBOQUANT=1`) for `>16K` contexts.
   - Resolve the ASMIE shared library across Linux (`.so`), macOS (`.dylib`), and Windows (`.dll`) via `BORESIGHT_ASMIE_LIB` -> `ASMIE_LIB_PATH` -> `asmie/build/` -> `asmie/build/native/` -> system path.
3. **SQLite WAL & FTS5 Write Contract (`db/schema.sql`)**:
   - All 6 external-content FTS5 tables (`reports_fts`, `sections_fts`, `techniques_fts`, `cves_fts`, `custom_docs_fts`, `bypasses_fts`) use `AFTER INSERT / DELETE / UPDATE` triggers.
   - **ALWAYS** upsert using `INSERT ... ON CONFLICT(...) DO UPDATE SET ...`. **NEVER** use `INSERT OR REPLACE` on FTS5-indexed tables (or rebuild via `INSERT INTO <tbl>_fts(<tbl>_fts) VALUES ('rebuild')` after bulk loads).
   - Negate SQLite's negative `bm25()` scores before adding positive vote/lift bonuses; quote every FTS5 query token (`"word"`); enforce `ESCAPE '\'` on every `LIKE` clause; keep the 100-char ReDoS guard on `parse_tech()`.
   - Preserve exact taxonomy invariants: `h1_weakness_id != cwe_id`, preserve non-zero CSV bounties (`COALESCE(NULLIF(excluded.bounty, 0), reports.bounty)`), chunk BOTH `body` (`origin='body'`) and `summary` (`origin='summary'`) with code-fence tracking, keep the 5 canonical SQLite performance indexes intact, and use `PRAGMA data_version` + `meta.data_at` (`data_version()` `0.016 ms`) to invalidate in-memory caches after mutations.
   - Preserve Retrieval v2 invariants: exact security-ID fast-path (`CVE-*`, `CWE-*`, `T\d{4}(.\d{3})?`, `CAPEC-*`, `WSTG-*`, `EDB-*`, `#report_id` -> `100%` Hit@1 `9/9`), 20 security acronym expansions, cached BLAS SGEMV scoring, and calibrated cross-scope RRF (`scope='all'` MRR@10 `0.8900`, `scripts/eval_retrieval.py --strict` 4/4 PASS).
   - Never mutate `data/boresight.db` in tests or read-only examples: open with `readonly=True` or operate on an isolated `sqlite3.Connection.backup()` snapshot in `/tmp`.
4. **`ARAG v1` Zero-Copy Binary Vector Layout (`vectors/asmie_rag_v1.bin`)**:
   - Little-Endian, 64-byte aligned payloads matching `asmie/examples/19_local_rag_hybrid_search/local_rag.c`:
     - `[0..63]` Header (64 B, `<4sHHIIIIQQQ16s`): `magic="ARAG"`, `version=1`, `header_size=64`, `dim=384`, `n_scopes=4`, `flags` (`bit0=Int8+scale+norm`, `bit1=trailing SHA-256`), `reserved=0`, `total_vectors=74840`, `dir_offset=64`, `data_offset=320`, `model_tag[16]`.
     - `[64 .. 64+64*n_scopes)` Scope Directory (64 B/entry, `<16sQQQQQQ`): `scope_name[16]`, `count`, `ids_offset` (`u64[count]`), `q_offset` (`i8[count*dim]`), `scales_offset` (`f32[count]`), `norms_offset` (`f32[count]`), `reserved=0`.
     - `[data_offset .. EOF-32)` 64-byte-aligned arrays per scope (`reports`, `sections`, `techniques`, `cves`).
     - `[EOF-32 .. EOF)` trailing 32-byte SHA-256 over `[0 .. EOF-32)`.
   - Symmetric Int8 quantization: `scale = max(|v|) / 127.0`, `q = clamp(round(v / scale), -127, 127)`, cosine error `< 0.001` vs FP32.
5. **Security, Prompt-Injection, Strict CSP, Zero-Em-Dash & Secret Hygiene**:
   - Fence all untrusted corpus text inside `<untrusted_report_content>` delimiters and neutralize `<|im_start|>`, `<|im_end|>`, `<|endoftext|>` before LLM prompting across all 7 LLM surfaces (`/api/v1/ask`, `/api/v1/agent/run`, `/api/v1/triage`, `/v1/chat/completions`, Ollama `/api/chat` & `/api/generate`, and Anthropic `/v1/messages`).
   - Preserve pure ASGI `_SecurityHeadersMiddleware` (`Content-Security-Policy: default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`), HTTP MCP guards (`Origin` `403`, body `> 64 KiB` `413`, batch `> 10` `400`, `GET`/`DELETE` `405`), `/api/v1/enrich` XXE `400` + `10 MiB` `413` caps, `/api/v1/docs` `source_path` traversal `400`, `pack import` zip-slip/tar-slip/symlink rejection, SSE disconnect `cancel_event` propagation, bounded `_ctx_pool` timeout (`503`), and optional `BORESIGHT_API_TOKEN` auth accepting both `Authorization: Bearer` and `x-api-key`.
   - **ZERO em-dashes (`U+2014`)** anywhere in tracked repository text files and exact **10-point version parity** across manifests (both enforced as hard CI failures by `scripts/check_repo.py`).
   - **NEVER** commit `data/`, `data/.receipt_key`, `.venv/`, `*.db*`, `*.gguf`, `*.onnx`, `*.asml`, `*.aspx`, `*.jsonl`, or `frontend/dist/`.
   - Always use Python 3.12 (`.venv/bin/python`, never pyenv 3.9).

---

## 2. Repository Map & Module Boundaries

| Path | Responsibility |
| :--- | :--- |
| `asmie/` | Git submodule pinned to `https://github.com/xonoxitron/asmie` (`v0.4.0`, `libasmie.so`, `asmie-cli`, `bindings/python/asmie.py`) |
| `backend/boresight/config.py` | `BORESIGHT_*` env settings (incl. `BORESIGHT_READONLY`), verified model SHA-256s, embedder presets, `libasmie.so` path resolution |
| `backend/boresight/models.py` | Verified HF model registry (`full`, `embedder-only`, `bge`, `all`), HTTP Range resume, atomic `.part` swap, strict SHA-256 verify |
| `backend/boresight/cli.py` | `boresight` CLI (`init`, `models`, `serve`, `mcp-stdio`, `search`, `hunt`, `enrich`, `ask`, `triage`, `add-doc`, `pack`, `doctor`) |
| `backend/boresight/sdk.py` | Zero-server in-process Python SDK (`BoresightKB`, `readonly=True` safe, incl. `hunt_target()`, `enrich_findings()`, `semantic_map()`, `semantic_neighbors()`, `program_matrix()`, `cve_matrix()`) |
| `backend/boresight/core/` | SQLite WAL DB (`db.py`), 18-class taxonomy (`taxonomy.py`), 18 defense tags (`defences.py`), CVE engine (`cves.py`), Chaos subdomains (`subdomains.py`), private notes (`custom_docs.py`), operator workflows (`workflows.py`: `hunt_target`, `enrich_findings`), all 16 tools (`tools.py`) |
| `backend/boresight/engine/` | ASMIE `ctypes` runtime + `ASPX` + `.asml` + FSM + disconnect cancellation (`asmie_runtime.py`), ONNX INT8 embedders + Retrieval v2 + BLAS SGEMV + RRF + 2D PCA `tanh` semantic map (`embeddings.py`), hash-chained `HMAC-SHA256` receipts (`receipts.py`), `/ask`, ReAct `/agent/run`, `/triage` + `finding_draft_md` (`agent.py`) |
| `backend/boresight/api/` | Dual Stdio+HTTP MCP (`mcp.py`: 16 tools + 5 `boresight://*` resources), OpenAI `/v1/*` w/ tool calling (`openai_compat.py`), Ollama `/api/*` w/ tool calling (`ollama_compat.py`), Anthropic `/v1/messages` + `/count_tokens` w/ tool calling (`anthropic_compat.py`), REST v1 + `/hunt` + `/enrich` + OpenAPI 3.1 (`v1.py`), 5-Lens Command Deck APIs (`atlas.py`) |
| `backend/boresight/ingest/` | Resumable offline corpus syncers (`h1_csv.py`, `h1_details.py`, `h1_api.py`, `indexer.py`, `feeds.py`, `lateral.py`, `runner.py`) |
| `backend/boresight/pipeline/` | 6x1T ONNX INT8 embedder builder (`embed_builder.py`), 5-track 0-leak trainsets (`trainset_builder.py`), `ARAG v1` & pack exporter/verifier + safe `.tar.gz`/`.zip` importer (`pack_exporter.py`), PEFT-to-`.asml` guide (`lora_guide.py`) |
| `frontend/` | 100% offline Vite + React + TypeScript 5-Lens Optical Command Deck (`components/deck/`), Interactive Scanner Enricher (`/enrich`), Dark/Light Archival Vellum themes, bidirectional URL deep-linking, & Local Intelligence Workbench SPA |
| `db/schema.sql` | Canonical SQLite WAL schema, 5 performance indexes, 6× external-content FTS5 tables & triggers, vector/receipt/ledger tables |
| `scripts/` | Offline sync (`boresight_ingest.py`, `sync_corpus.sh`), pipeline (`boresight_pipeline.py`, `build_knowledge_pack.sh`), read-only retrieval/SQL benchmark harness (`eval_retrieval.py`), repo hygiene, 10-point version parity & zero-em-dash gate (`check_repo.py`) |
| `examples/` | 64 runnable examples & IDE MCP configs across `01_`..`10_` (incl. Ollama, Anthropic, OpenAI/MCP tool calling & resources, pure Rust `ARAG v1`, Burp/Nuclei/SARIF & `xonoxitron` bridges) + `examples/README.md` + `examples/run_all_smoke.sh` |
| `tests/` | Full verification & deep QA suite (`test_schema_and_bugfixes.py`, `test_trainset_and_pack.py`, `test_sdk_mcp_api.py`, `test_offline_ui.py`, `test_v02_deep_qa.py`, `test_v03_eval_and_qa.py`) |
| `deploy/` | Hardened multi-stage `Dockerfile`, `docker-compose.yml`, and `systemd` service/timer units |
| `assets/` & `docs/` | Dark/light optical reticle SVGs, UI captures, `ARCHITECTURE.md`, `BENCHMARKS.md`, `VERIFICATION.md`, `BRANDING.md`, `BRAND_AND_SEO.md` |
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

# 2. Build & verify ASMIE v0.4.0 submodule (libasmie.so + 8/8 CTest) and offline SPA
make asmie
make frontend

# 3. Verify bare-metal runtime, models, tokenizer, ONNX embedder, SQLite & 6x FTS5
make doctor
.venv/bin/boresight doctor --fast --json
.venv/bin/boresight doctor --fast --embedder-only --json

# 4. Run offline read-only Retrieval v2 & SQL performance benchmark harness (4/4 SLAs)
make eval EVAL_FLAGS=--strict

# 5. Run full independent verification & deep QA suite (schema, 0-leak trainset, pack, SDK, 16-tool MCP+Resources, OpenAI/Ollama/Anthropic tools, Command Deck, /enrich, live ASMIE, Playwright offline UI)
make test
# Or directly:
.venv/bin/python -m pytest -v tests/

# 6. Run all fast deterministic offline examples across 01_-10_ (64 files: Rust, C99, Go, Node 25, Python SDK, CLI hunt/enrich, Stdio MCP, scanner & ecosystem bridges, Docker/CI, trainset audit, embedder swap)
make test-examples
# Optional extended coverage:
bash examples/run_all_smoke.sh --with-server
bash examples/run_all_smoke.sh --with-llm

# 7. Verify 360-degree Portable Knowledge Pack (23/23 SHA-256 + SQLite + 6x FTS5 + ARAG v1)
.venv/bin/boresight pack verify data/portable/latest

# 8. Repository hygiene, 10-point version parity, zero-em-dash U+2014 gate, secret scan, SVG/PNG validation, link & zero-CDN audit
make audit
# Or directly:
python3 scripts/check_repo.py --strict-security --check-frontend-dist
```
