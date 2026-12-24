# Boresight Examples: Interactive Use-Case Matrix (65 Files Across 10 Tracks)

Boresight (`v0.5.0`) ships **65 runnable scripts, IDE MCP configs, polyglot C99/Go/Rust/Node.js consumers, OpenAI/Anthropic/Ollama tool-calling & MCP Resources clients, scanner & `xonoxitron` ecosystem bridges, reusable GitHub Action workflow, ML training recipes, and bare-metal ASMIE `v0.4.0` benchmarks** across 10 directories (`01_` through `10_`), plus a 1-command offline smoke runner ([`run_all_smoke.sh`](run_all_smoke.sh)).

Every default smoke script runs **100% offline (`BORESIGHT_OFFLINE=1`)** and leaves `data/boresight.db` completely untouched (`readonly=True` or isolated `/tmp` WAL-safe backups).

---

## 1-Command Offline Smoke Runner (`run_all_smoke.sh`)

```bash
# Fast deterministic offline suite across tracks 01_-10_ (C99, Go, Rust, Node 25, Python SDK, CLI hunt/enrich, Stdio MCP, eval_retrieval --quick, scanner & ecosystem bridges, Docker/CI audit, trainset audit, ONNX embedders)
bash examples/run_all_smoke.sh

# Also spin up a temporary isolated localhost server on :18791 and test HTTP MCP + Resources, OpenAI/Anthropic/Ollama tool calling, /api/v1/hunt, /api/v1/enrich, OpenAI /v1/embeddings & curl cheatsheet
bash examples/run_all_smoke.sh --with-server

# Also run live bare-metal ASMIE v0.4.0 Qwen2.5-Coder-3B examples (ASPX cache, JSON/ENUM FSM, .asml LoRA hot-swap, ReAct)
bash examples/run_all_smoke.sh --with-llm

# Run everything (offline + temporary server + live ASMIE)
bash examples/run_all_smoke.sh --all
```

Or via the root `Makefile`: `make test-examples`.

---

## Decision Matrix: "I want to... -> Run this command"

| I want to... | Run this command | File | Mode & Typical Time |
| :--- | :--- | :--- | :--- |
| **Verify my local Boresight stack in 5 seconds** | `./examples/01_quickstart_bootstrap/bootstrap.sh` | [`01_quickstart_bootstrap/bootstrap.sh`](01_quickstart_bootstrap/bootstrap.sh) | Offline · ~3 s |
| **Prove 0 CDN URLs, healthy DB & 532/532 pack SHA-256** | `./examples/01_quickstart_bootstrap/verify_offline.sh` | [`01_quickstart_bootstrap/verify_offline.sh`](01_quickstart_bootstrap/verify_offline.sh) | Offline · ~5 s |
| **Take a 60-second Python SDK tour (+ optional LLM)** | `.venv/bin/python examples/01_quickstart_bootstrap/quickstart.py` | [`01_quickstart_bootstrap/quickstart.py`](01_quickstart_bootstrap/quickstart.py) | Offline · ~3 s (`--with-llm` ~25 s) |
| **Build a pre-hunt bug bounty recon dossier** | `.venv/bin/python examples/02_python_sdk/01_bug_bounty_recon.py --program Shopify` | [`02_python_sdk/01_bug_bounty_recon.py`](02_python_sdk/01_bug_bounty_recon.py) | Offline · ~2 s |
| **Tune hybrid RRF (`alpha`, `rrf_k`) & query all 11 feeds** | `.venv/bin/python examples/02_python_sdk/02_hybrid_semantic_search.py` | [`02_python_sdk/02_hybrid_semantic_search.py`](02_python_sdk/02_hybrid_semantic_search.py) | Offline · ~3 s |
| **Find duplicate clusters & fix-regression chains** | `.venv/bin/python examples/02_python_sdk/03_similar_reports_and_chains.py --report-id 341876` | [`02_python_sdk/03_similar_reports_and_chains.py`](02_python_sdk/03_similar_reports_and_chains.py) | Offline · ~2 s |
| **Extract WAF/SSRF/2FA bypasses, GTFOBins & LOLBAS** | `.venv/bin/python examples/02_python_sdk/04_defense_bypass_and_payloads.py` | [`02_python_sdk/04_defense_bypass_and_payloads.py`](02_python_sdk/04_defense_bypass_and_payloads.py) | Offline · ~2 s |
| **Audit a software stack against KEV, EPSS & Nuclei** | `.venv/bin/python examples/02_python_sdk/05_cve_stack_audit.py` | [`02_python_sdk/05_cve_stack_audit.py`](02_python_sdk/05_cve_stack_audit.py) | Offline · ~2 s |
| **Map a vuln across H1 -> ATT&CK -> OWASP -> SigmaHQ** | `.venv/bin/python examples/02_python_sdk/06_purple_team_remediation.py` | [`02_python_sdk/06_purple_team_remediation.py`](02_python_sdk/06_purple_team_remediation.py) | Offline · ~3 s |
| **Index private engagement Markdown notes safely** | `.venv/bin/python examples/02_python_sdk/07_private_pentest_notes.py` | [`02_python_sdk/07_private_pentest_notes.py`](02_python_sdk/07_private_pentest_notes.py) | Offline `/tmp` copy · ~2 s |
| **Run a CI/CD CVE & finding gate emitting SARIF 2.1.0** | `.venv/bin/python examples/02_python_sdk/08_ci_security_gate.py --fail-on kev` | [`02_python_sdk/08_ci_security_gate.py`](02_python_sdk/08_ci_security_gate.py) | Offline · ~2 s (exits `2` on breach) |
| **Generate a CLI Markdown hunt dossier for a program** | `./examples/03_cli_workflows/bug_bounty_hunt.sh --program Shopify` | [`03_cli_workflows/bug_bounty_hunt.sh`](03_cli_workflows/bug_bounty_hunt.sh) | Offline · ~5 s |
| **Generate a 7-section Red/Blue Markdown brief** | `./examples/03_cli_workflows/purple_team_brief.sh --topic "SSRF cloud metadata"` | [`03_cli_workflows/purple_team_brief.sh`](03_cli_workflows/purple_team_brief.sh) | Offline · ~6 s |
| **Pipe `--format jsonl` into `jq` / CSV / NDJSON** | `./examples/03_cli_workflows/shell_pipelines_jq.sh` | [`03_cli_workflows/shell_pipelines_jq.sh`](03_cli_workflows/shell_pipelines_jq.sh) | Offline · ~5 s |
| **Plan an online-staging -> air-gap pack transfer** | `./examples/03_cli_workflows/airgapped_sync_and_pack.sh` | [`03_cli_workflows/airgapped_sync_and_pack.sh`](03_cli_workflows/airgapped_sync_and_pack.sh) | Offline (`--dry-run`) · ~3 s |
| **Configure Claude / Cursor / Antigravity / Zed MCP** | `./examples/04_mcp_clients/bootstrap_mcp.sh --client all --out-dir /tmp/mcp --test` | [`04_mcp_clients/bootstrap_mcp.sh`](04_mcp_clients/bootstrap_mcp.sh) | Offline Stdio · ~2 s |
| **Drive Stdio MCP from stdlib-only Python** | `python3 examples/04_mcp_clients/stdio_mcp_client.py` | [`04_mcp_clients/stdio_mcp_client.py`](04_mcp_clients/stdio_mcp_client.py) | Offline Stdio · ~2 s |
| **Test Streamable HTTP MCP + 4 security guards** | `.venv/bin/python examples/04_mcp_clients/http_mcp_client.py` | [`04_mcp_clients/http_mcp_client.py`](04_mcp_clients/http_mcp_client.py) | Needs `boresight serve` · ~2 s |
| **Call local OpenAI `/v1/chat/completions` & `/v1/embeddings`** | `.venv/bin/python examples/05_openai_and_rest/02_openai_embeddings.py` | [`05_openai_and_rest/02_openai_embeddings.py`](05_openai_and_rest/02_openai_embeddings.py) | Needs `boresight serve` · ~2 s |
| **Stream `/api/v1/ask`, ReAct `/agent/run` & `/triage`** | `.venv/bin/python examples/05_openai_and_rest/03_local_ask_and_react_agent.py --mode ask` | [`05_openai_and_rest/03_local_ask_and_react_agent.py`](05_openai_and_rest/03_local_ask_and_react_agent.py) | Server + ASMIE · ~20 s |
| **Run 11 `curl` recipes across REST, OpenAI & MCP** | `./examples/05_openai_and_rest/05_curl_cheatsheet.sh` | [`05_openai_and_rest/05_curl_cheatsheet.sh`](05_openai_and_rest/05_curl_cheatsheet.sh) | Needs `boresight serve` · ~2 s |
| **Run a zero-server ReAct agent on `BoresightKB` + ASMIE** | `.venv/bin/python examples/06_agent_frameworks/01_custom_asmie_react_agent.py --dry-run` | [`06_agent_frameworks/01_custom_asmie_react_agent.py`](06_agent_frameworks/01_custom_asmie_react_agent.py) | Offline (`--dry-run` ~2 s; live ~30 s) |
| **Wire all tools into LangChain, CrewAI, AutoGen, OpenAI** | `.venv/bin/python examples/06_agent_frameworks/02_framework_tool_adapters.py` | [`06_agent_frameworks/02_framework_tool_adapters.py`](06_agent_frameworks/02_framework_tool_adapters.py) | Offline · ~2 s |
| **Run an automated Red Team vs Blue Team tabletop** | `.venv/bin/python examples/06_agent_frameworks/03_red_blue_tabletop.py` | [`06_agent_frameworks/03_red_blue_tabletop.py`](06_agent_frameworks/03_red_blue_tabletop.py) | Offline · ~2 s (`--with-llm` ~25 s) |
| **Query `ARAG v1` Int8 vectors in pure ISO C99 (`3.43 ms`)** | `make -C examples/07_portable_360_embed run && make -C examples/07_portable_360_embed clean` | [`07_portable_360_embed/c_arag_vector_search.c`](07_portable_360_embed/c_arag_vector_search.c) | Offline C99 · ~1 s |
| **Query `ARAG v1` Int8 vectors in zero-dep Go (`7.98 ms`)** | `go run examples/07_portable_360_embed/go_arag_reader.go` | [`07_portable_360_embed/go_arag_reader.go`](07_portable_360_embed/go_arag_reader.go) | Offline Go · ~2 s |
| **Query SQLite FTS5 + Int8 vectors in zero-npm Node 25** | `node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs` | [`07_portable_360_embed/node_sqlite_and_vectors.mjs`](07_portable_360_embed/node_sqlite_and_vectors.mjs) | Offline Node 25 · ~2 s |
| **Prove single-file air-gap DB portability in empty `/tmp`** | `bash examples/07_portable_360_embed/pack_airgap_transfer.sh` | [`07_portable_360_embed/pack_airgap_transfer.sh`](07_portable_360_embed/pack_airgap_transfer.sh) | Offline · ~4 s |
| **Audit 61,632 trainset records for SHA-256 & 0 leakage** | `.venv/bin/python examples/08_trainset_and_lora/01_inspect_and_audit_trainset.py` | [`08_trainset_and_lora/01_inspect_and_audit_trainset.py`](08_trainset_and_lora/01_inspect_and_audit_trainset.py) | Offline · ~2 s |
| **Generate Axolotl / Unsloth / TRL / HF training configs** | `.venv/bin/python examples/08_trainset_and_lora/02_prepare_training_configs.py` | [`08_trainset_and_lora/02_prepare_training_configs.py`](08_trainset_and_lora/02_prepare_training_configs.py) | Offline · ~2 s |
| **Validate 11,441 triplets & score baseline embedder** | `.venv/bin/python examples/08_trainset_and_lora/03_finetune_embedder_recipe.py --validate-data` | [`08_trainset_and_lora/03_finetune_embedder_recipe.py`](08_trainset_and_lora/03_finetune_embedder_recipe.py) | Offline · ~4 s |
| **Benchmark live ASMIE `.asml` LoRA hot-swap (`1.32 us/op`)** | `.venv/bin/python examples/08_trainset_and_lora/04_asmie_lora_hotswap_demo.py` | [`08_trainset_and_lora/04_asmie_lora_hotswap_demo.py`](08_trainset_and_lora/04_asmie_lora_hotswap_demo.py) | Live ASMIE · ~20 s |
| **Benchmark direct `libasmie.so` + `89.8x` `ASPX` cache** | `.venv/bin/python examples/09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py` | [`09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py`](09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py) | Live ASMIE · ~35 s |
| **Test RFC 8259 JSON & 18-class ENUM constrained FSMs** | `.venv/bin/python examples/09_bare_metal_asmie/02_constrained_json_and_enum.py` | [`09_bare_metal_asmie/02_constrained_json_and_enum.py`](09_bare_metal_asmie/02_constrained_json_and_enum.py) | Live ASMIE · ~45 s |
| **Compare `all-MiniLM-L6-v2` vs `bge-small-en-v1.5` ONNX** | `.venv/bin/python examples/09_bare_metal_asmie/03_swap_onnx_embedders.py` | [`09_bare_metal_asmie/03_swap_onnx_embedders.py`](09_bare_metal_asmie/03_swap_onnx_embedders.py) | Offline ONNX · ~6 s |
| **Connect Ollama clients (Open WebUI, Continue, Aider, LangChain)** | `.venv/bin/python examples/10_broad_compatibility/01_ollama_compat_client.py --fast` | [`10_broad_compatibility/01_ollama_compat_client.py`](10_broad_compatibility/01_ollama_compat_client.py) | Server + ASMIE · ~10 s |
| **Call Anthropic Messages API (`/v1/messages` + SSE)** | `.venv/bin/python examples/10_broad_compatibility/02_anthropic_messages_client.py --fast` | [`10_broad_compatibility/02_anthropic_messages_client.py`](10_broad_compatibility/02_anthropic_messages_client.py) | Server + ASMIE · ~7 s |
| **Query `ARAG v1` Int8 vectors in zero-crate Rust (`2.04 ms`)** | `cargo run --release --offline --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml --target-dir /tmp/boresight-rust-arag` | [`10_broad_compatibility/03_rust_arag_reader/src/main.rs`](10_broad_compatibility/03_rust_arag_reader/src/main.rs) | Offline Rust · ~2 s |
| **Enrich Nuclei JSONL, Burp XML & SARIF 2.1.0 offline** | `.venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py` | [`10_broad_compatibility/04_burp_nuclei_sarif_bridge.py`](10_broad_compatibility/04_burp_nuclei_sarif_bridge.py) | Offline · ~2 s |
| **Export bundles for `metamorph`, `bounty-report-studio` & `ebpf-sentinel`** | `.venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py` | [`10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py`](10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py) | Offline · ~2 s |
| **Audit Docker, Compose & systemd hardening + headless CI** | `./examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh` | [`10_broad_compatibility/06_docker_and_ci_quickstart.sh`](10_broad_compatibility/06_docker_and_ci_quickstart.sh) | Offline · ~4 s |
| **Verify `v0.3.0` OpenAI/Anthropic/Ollama tools, MCP Resources, `/hunt` & `/enrich`** | `.venv/bin/python examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py --fast` | [`10_broad_compatibility/07_tool_calling_and_mcp_resources.py`](10_broad_compatibility/07_tool_calling_and_mcp_resources.py) | Server + ASMIE · ~12 s (`--skip-llm` ~2 s) |

---

## Complete File Index (All 65 Files Across `01_`-`10_`)

### `01_quickstart_bootstrap/` (4 files)
- [`01_quickstart_bootstrap/README.md`](01_quickstart_bootstrap/README.md) : 5-minute walkthrough and runtime path layout
- [`01_quickstart_bootstrap/bootstrap.sh`](01_quickstart_bootstrap/bootstrap.sh) : 1-command stack sanity check, `boresight doctor`, hybrid search & optional `--serve`
- [`01_quickstart_bootstrap/verify_offline.sh`](01_quickstart_bootstrap/verify_offline.sh) : 5-gate air-gap proof (0 CDN URLs, doctor, hybrid + OWASP search, 532/532 pack SHA-256)
- [`01_quickstart_bootstrap/quickstart.py`](01_quickstart_bootstrap/quickstart.py) : 60-second 6-pillar SDK tour + optional `--with-llm` ASMIE synthesis

### `02_python_sdk/` (9 files)
- [`02_python_sdk/README.md`](02_python_sdk/README.md) : Zero-server `BoresightKB` SDK overview
- [`02_python_sdk/01_bug_bounty_recon.py`](02_python_sdk/01_bug_bounty_recon.py) : Program history, Chaos surface, feature test plan & playbooks
- [`02_python_sdk/02_hybrid_semantic_search.py`](02_python_sdk/02_hybrid_semantic_search.py) : `lexical` vs `semantic` vs `hybrid` RRF sweep & all 11 lateral feeds
- [`02_python_sdk/03_similar_reports_and_chains.py`](02_python_sdk/03_similar_reports_and_chains.py) : Int8 cosine neighbors, duplicate clusters & fix-regression chains
- [`02_python_sdk/04_defense_bypass_and_payloads.py`](02_python_sdk/04_defense_bypass_and_payloads.py) : All 18 defense categories + PATT, HackTricks, GTFOBins & LOLBAS
- [`02_python_sdk/05_cve_stack_audit.py`](02_python_sdk/05_cve_stack_audit.py) : Stack CVE audit with CISA KEV, FIRST EPSS, Nuclei YAML & Exploit-DB
- [`02_python_sdk/06_purple_team_remediation.py`](02_python_sdk/06_purple_team_remediation.py) : End-to-end H1 -> ATT&CK/CWE/CAPEC -> OWASP -> SigmaHQ dossier
- [`02_python_sdk/07_private_pentest_notes.py`](02_python_sdk/07_private_pentest_notes.py) : WAL-safe `/tmp` backup, `custom_docs` CRUD + ONNX Int8 embed & cleanup
- [`02_python_sdk/08_ci_security_gate.py`](02_python_sdk/08_ci_security_gate.py) : Offline CI/CD gate emitting JSON + SARIF 2.1.0 (`0` pass, `2` policy breach)

### `03_cli_workflows/` (5 files)
- [`03_cli_workflows/README.md`](03_cli_workflows/README.md) : Composable CLI workflows and output formats (`table`/`json`/`jsonl`/`md`)
- [`03_cli_workflows/bug_bounty_hunt.sh`](03_cli_workflows/bug_bounty_hunt.sh) : Program-scoped hunt workflow writing a Markdown dossier
- [`03_cli_workflows/purple_team_brief.sh`](03_cli_workflows/purple_team_brief.sh) : 7-section Red-to-Blue Markdown brief across H1 + ATT&CK + CWE/CAPEC + OWASP + SigmaHQ
- [`03_cli_workflows/shell_pipelines_jq.sh`](03_cli_workflows/shell_pipelines_jq.sh) : 5 Unix JSON/JSONL pipelines (`jq` CSV, lateral tally, KEV/EPSS, bounty agg, batch NDJSON)
- [`03_cli_workflows/airgapped_sync_and_pack.sh`](03_cli_workflows/airgapped_sync_and_pack.sh) : Staging-to-airgap refresh & pack import workflow (`--dry-run` safe default)

### `04_mcp_clients/` (10 files)
- [`04_mcp_clients/README.md`](04_mcp_clients/README.md) : Dual Stdio/HTTP MCP setup guide & 16-tool + resources reference
- [`04_mcp_clients/claude_code_mcp.json`](04_mcp_clients/claude_code_mcp.json) : Drop-in Claude Code `.mcp.json`
- [`04_mcp_clients/claude_desktop_config.json`](04_mcp_clients/claude_desktop_config.json) : Drop-in Claude Desktop config
- [`04_mcp_clients/cursor_mcp.json`](04_mcp_clients/cursor_mcp.json) : Drop-in Cursor `.cursor/mcp.json`
- [`04_mcp_clients/antigravity_mcp.json`](04_mcp_clients/antigravity_mcp.json) : Drop-in Antigravity MCP config
- [`04_mcp_clients/windsurf_mcp.json`](04_mcp_clients/windsurf_mcp.json) : Drop-in Windsurf MCP config
- [`04_mcp_clients/zed_mcp.json`](04_mcp_clients/zed_mcp.json) : Drop-in Zed `context_servers` config
- [`04_mcp_clients/bootstrap_mcp.sh`](04_mcp_clients/bootstrap_mcp.sh) : Auto-path MCP config emitter + live Stdio JSON-RPC handshake test
- [`04_mcp_clients/stdio_mcp_client.py`](04_mcp_clients/stdio_mcp_client.py) : Zero-dep Python Stdio MCP client (tools, aliases, lateral filters, `hunt_program`)
- [`04_mcp_clients/http_mcp_client.py`](04_mcp_clients/http_mcp_client.py) : Streamable HTTP MCP client + 4 security-guard assertions (`403`/`405`/`400`/`-32602`)

### `05_openai_and_rest/` (6 files)
- [`05_openai_and_rest/README.md`](05_openai_and_rest/README.md) : OpenAI `/v1/*`, REST `/api/v1/*`, and Command Deck `/api/*` guide
- [`05_openai_and_rest/01_openai_chat_and_rag.py`](05_openai_and_rest/01_openai_chat_and_rag.py) : Drop-in `/v1/chat/completions` (`boresight-analyst` SSE & raw `qwen2.5-coder-3b-instruct`)
- [`05_openai_and_rest/02_openai_embeddings.py`](05_openai_and_rest/02_openai_embeddings.py) : Local `/v1/embeddings` 384d comparison (`all-MiniLM-L6-v2` vs `bge-small-en-v1.5`)
- [`05_openai_and_rest/03_local_ask_and_react_agent.py`](05_openai_and_rest/03_local_ask_and_react_agent.py) : Live SSE `/api/v1/ask` + `/api/v1/agent/run` + cryptographic HMAC chain check
- [`05_openai_and_rest/04_prereport_triage.py`](05_openai_and_rest/04_prereport_triage.py) : Pre-submission `/api/v1/triage` duplicate/informative risk & ASMIE strengthening plan
- [`05_openai_and_rest/05_curl_cheatsheet.sh`](05_openai_and_rest/05_curl_cheatsheet.sh) : 11 live `curl` recipes across health, graph, 11 feeds, semantic search, OpenAI & MCP

### `06_agent_frameworks/` (4 files)
- [`06_agent_frameworks/README.md`](06_agent_frameworks/README.md) : Wiring guide for LangChain/LangGraph, CrewAI, AutoGen & OpenAI Agents SDK
- [`06_agent_frameworks/01_custom_asmie_react_agent.py`](06_agent_frameworks/01_custom_asmie_react_agent.py) : Zero-server ReAct agent (`BoresightKB` + `AsmieRuntime`, `json_mode=True`, `ASPX`, fencing)
- [`06_agent_frameworks/02_framework_tool_adapters.py`](06_agent_frameworks/02_framework_tool_adapters.py) : Universal tool adapters (OpenAI JSON Schema, LangChain, CrewAI, AutoGen)
- [`06_agent_frameworks/03_red_blue_tabletop.py`](06_agent_frameworks/03_red_blue_tabletop.py) : Red Team (H1/HackTricks/ATT&CK/PATT) vs Blue Team (OWASP/SigmaHQ/KEV) tabletop

### `07_portable_360_embed/` (7 files)
- [`07_portable_360_embed/README.md`](07_portable_360_embed/README.md) : Portable pack anatomy, `ARAG v1` binary spec, Pandas/DuckDB/`sqlite3` one-liners
- [`07_portable_360_embed/Makefile`](07_portable_360_embed/Makefile) : Build/run/clean rules for `c_arag_vector_search.c`
- [`07_portable_360_embed/c_arag_vector_search.c`](07_portable_360_embed/c_arag_vector_search.c) : Zero-dep ISO C99 `ARAG v1` parser + inline SHA-256 + `3.43 ms` Int8 top-K search
- [`07_portable_360_embed/go_arag_reader.go`](07_portable_360_embed/go_arag_reader.go) : Stdlib-only Go 1.27 `ARAG v1` verifier + `7.98 ms` Int8 top-K search
- [`07_portable_360_embed/node_sqlite_and_vectors.mjs`](07_portable_360_embed/node_sqlite_and_vectors.mjs) : Zero-npm Node 25 `node:sqlite` FTS5 (`2.52 ms`) + `Int8Array` cosine (`14.47 ms`)
- [`07_portable_360_embed/corpus_analytics.py`](07_portable_360_embed/corpus_analytics.py) : Stdlib-only offline analytics & `JSONL.gz == boresight.db == manifest.json` parity
- [`07_portable_360_embed/pack_airgap_transfer.sh`](07_portable_360_embed/pack_airgap_transfer.sh) : End-to-end single-file `boresight.db` transfer into isolated `/tmp` dir

### `08_trainset_and_lora/` (5 files)
- [`08_trainset_and_lora/README.md`](08_trainset_and_lora/README.md) : 5-track 61,632-record trainset anatomy & PEFT-to-`.asml` deployment guide
- [`08_trainset_and_lora/01_inspect_and_audit_trainset.py`](08_trainset_and_lora/01_inspect_and_audit_trainset.py) : `18/18` SHA-256 verification, distributions, samples & 6-check zero-leakage audit
- [`08_trainset_and_lora/02_prepare_training_configs.py`](08_trainset_and_lora/02_prepare_training_configs.py) : Generates & validates Axolotl YAML, Unsloth/TRL SFT+DPO script & offline HF `datasets` loader
- [`08_trainset_and_lora/03_finetune_embedder_recipe.py`](08_trainset_and_lora/03_finetune_embedder_recipe.py) : Sentence-Transformers `MultipleNegativesRankingLoss` + ONNX INT8 export & `--validate-data`
- [`08_trainset_and_lora/04_asmie_lora_hotswap_demo.py`](08_trainset_and_lora/04_asmie_lora_hotswap_demo.py) : Synthesizes SHA-256 `.asml`, benchmarks `1.32 us/op` (`379K swaps/s`) & live generation

### `09_bare_metal_asmie/` (4 files)
- [`09_bare_metal_asmie/README.md`](09_bare_metal_asmie/README.md) : Mandatory HF Rust tokenizer rules, `threads=6`/`kv_dtype="i8"` & C99 `asmie.h` recipe
- [`09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py`](09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py) : Direct `libasmie.so` + `ASPX` prefix cache benchmark (`89.8x` restore, `22.0x` TTFT)
- [`09_bare_metal_asmie/02_constrained_json_and_enum.py`](09_bare_metal_asmie/02_constrained_json_and_enum.py) : RFC 8259 JSON (`2/2`) & 18-class `AsmieGrammar.enum` (`6/6` exact match) on H1 reports
- [`09_bare_metal_asmie/03_swap_onnx_embedders.py`](09_bare_metal_asmie/03_swap_onnx_embedders.py) : Side-by-side `all-MiniLM-L6-v2` vs `bge-small-en-v1.5` INT8 ONNX benchmark (80 triplets + ablation)

### `10_broad_compatibility/` (11 files)
- [`10_broad_compatibility/README.md`](10_broad_compatibility/README.md) : Full compatibility matrix & copy-paste configs for Open WebUI, Continue.dev, Aider, Obsidian Copilot, LangChain, LlamaIndex, Anthropic SDK, Rust, scanners, Docker/K8s/systemd, GitHub Action & `v0.3.0` tool calling / MCP resources
- [`10_broad_compatibility/01_ollama_compat_client.py`](10_broad_compatibility/01_ollama_compat_client.py) : Ollama REST + NDJSON verifier (`/api/version`, `/api/tags`, `/api/show`, `/api/embed`, `/api/generate`, grounded `/api/chat`)
- [`10_broad_compatibility/02_anthropic_messages_client.py`](10_broad_compatibility/02_anthropic_messages_client.py) : Anthropic `/v1/messages` non-stream JSON + full 6-event SSE lifecycle verifier (`x-api-key` + `anthropic-version`)
- [`10_broad_compatibility/03_rust_arag_reader/Cargo.toml`](10_broad_compatibility/03_rust_arag_reader/Cargo.toml) : Zero-crate pure Rust `ARAG v1` package manifest (`0` external crates)
- [`10_broad_compatibility/03_rust_arag_reader/src/main.rs`](10_broad_compatibility/03_rust_arag_reader/src/main.rs) : Zero-crate Rust `ARAG v1` parser + FIPS 180-4 SHA-256 verifier + `2.04 ms` (`7.51M vec/s`) Int8 cosine search
- [`10_broad_compatibility/03_rust_arag_reader/.gitignore`](10_broad_compatibility/03_rust_arag_reader/.gitignore) : Ignores Rust `target/` & `Cargo.lock` build outputs
- [`10_broad_compatibility/04_burp_nuclei_sarif_bridge.py`](10_broad_compatibility/04_burp_nuclei_sarif_bridge.py) : Offline Nuclei JSONL, Burp Suite XML, SARIF 2.1.0, Nmap XML & SBOM bridge via `kb.enrich_findings()` + `defusedxml` -> Markdown, JSON & SARIF
- [`10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py`](10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py) : Offline `kb.hunt_target()` bridge generating schema-validated `metamorph` JSON, `bounty-report-studio` JSON+Markdown & `ebpf-sentinel` YAML (`docs/schemas/*.v1.json`)
- [`10_broad_compatibility/06_docker_and_ci_quickstart.sh`](10_broad_compatibility/06_docker_and_ci_quickstart.sh) : Audits Dockerfile/Compose/Kubernetes/systemd hardening invariants + runs headless offline CLI & SDK smoke checks
- [`10_broad_compatibility/07_tool_calling_and_mcp_resources.py`](10_broad_compatibility/07_tool_calling_and_mcp_resources.py) : Verifies `v0.3.0` OpenAI/Anthropic/Ollama tool calling, Anthropic `/v1/messages/count_tokens`, MCP `resources/*`, `/api/v1/hunt`, and `/api/v1/enrich` (5 formats + XXE guard)
- [`10_broad_compatibility/github_action_enrich_sarif.yml`](10_broad_compatibility/github_action_enrich_sarif.yml) : Reusable GitHub Actions consumer workflow wiring `xonoxitron/boresight@v0.5.0` (`action.yml`) to offline SBOM/scanner enrichment & SARIF Code Scanning upload
