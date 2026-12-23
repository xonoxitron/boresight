# Boresight v0.2.0 - Independent Verification & Deep QA Audit Report

> **Verifier Role**: Independent quality, security, protocol-compatibility, offline-boundary, fuzzing, concurrency, and end-to-end headless browser verification (`tests/**`, `docs/VERIFICATION.md`). Zero production files modified by verifier.
> **Test Suite**: [tests/](../tests/) (`conftest.py`, `test_schema_and_bugfixes.py`, `test_trainset_and_pack.py`, `test_sdk_mcp_api.py`, `test_offline_ui.py`, `test_v02_deep_qa.py`)
> **Pass 1 Status (`v0.1.0`)**: **27 / 27 PASS** (4 defects caught, fixed by owners, and independently re-verified).
> **Pass 2 Status (`v0.1.0` Final, 100% H1 + 11 Lateral Sources + 74,840 Vectors)**: **30 / 30 PASS**.
> **Pass 3 Status (`v0.2.0` Release Deep QA)**: **44 / 44 PASS** (`572.72s`) - **0 open defects**, **0 leakage**, **0 external network calls**, **0 DB mutations** (`data/boresight.db` SHA-256 identical pre/post run).

---

## 1. Executive Summary (`v0.2.0` Pass 3 Final - 44 / 44 PASS)

| Verification Domain | Suite File | Pass 3 Result | Verified Invariants |
|---|---|---:|---|
| **Schema, 100% H1, 11 Lateral Sources, 100% Vectors & Bugfixes** | [test_schema_and_bugfixes.py](../tests/test_schema_and_bugfixes.py) | **10 / 10 PASS** | WAL mode, `PRAGMA integrity_check = ok`, `0` FK violations, all 6 FTS5 `integrity-check`s `ok`; **100.0% H1 completion** (`15,316` total, `pending_detail == 0`, `12,589` HTTP 200, `2,727` 404/410, `9,913` body, `3,825` summary, `43,082` fence-aware `sections` spanning `38,503` body + `4,579` summary); all **11 lateral infosec sources** (`10,088` `techniques` rows); **100.0% Int8 vector coverage** (`74,840` vectors, `0` orphans across `reports`, `sections`, `techniques`, `cves`); `h1_weakness_id != cwe_id` (`11,321` H1 IDs cleanly separated from `13,405` MITRE CWEs, `0` numeric CWE leaks); exact `ingest`/`core` taxonomy & 18-defence parity; 100-char ReDoS guard (`< 1 ms` on 50k chars); SQL `ESCAPE '\'` LIKE guard; zero runtime outbound sockets. |
| **5-Track Trainset & 360-Degree Portable Pack** | [test_trainset_and_pack.py](../tests/test_trainset_and_pack.py) | **5 / 5 PASS** | Every SHA-256 in `data/trainset/manifest.json` (`356adbeb...`) and `data/portable/latest/manifest.json` (`eee2e918...`) verified; all **`60,380` JSONL lines** across 5 tracks x 3 splits parsed & validated (`>= 40` char hard-negative floor enforced across all `11,439` triplets); **5-way independent zero-leakage audit PASSED** (`0` report ID, `(program, title)`, `original_report_id`, body/summary prefix, AND lateral `(source, base_url)` parent-doc leaks); `train_lora_to_asml.py --dry-run` PASS; `boresight pack verify data/portable/latest` PASS (`23/23` files); standalone `boresight.db` (`c7f83c47...`) verified completely isolated in empty `/tmp` dir via `BoresightKB(readonly=True)` including lateral `MITRE-ATTACK` filtering; `vectors/asmie_rag_v1.bin` (`7bd52c78...`, `ARAG v1`, **`74,840`** Int8 vectors) 64B alignment, trailing SHA-256, and byte-exact SQLite vector/scale/norm parity. |
| **360-Degree SDK, Dual MCP, OpenAI, Live ASMIE & 11-Source Lateral Matrix** | [test_sdk_mcp_api.py](../tests/test_sdk_mcp_api.py) | **11 / 11 PASS** | `BoresightKB(readonly=True)` all 14 tools + `custom_docs` CRUD -> immediate Int8 embedding; Stdio MCP (`boresight mcp-stdio`) & HTTP MCP (`POST /api/mcp`) 14 `boresight_*` + `hexbrain_*` + unprefixed aliases, prompts, guards (`Origin` 403, `> 64 KiB` 413, `> 10` batch 400, `GET`/`DELETE` 405); OpenAI `/v1/{models,embeddings,chat/completions}` (MiniLM & BGE-small 384d L2-normalized + SSE); live ASMIE v0.4.0 `/ask` (JSON + SSE + prompt-injection & ChatML control-token fencing), `/agent/run` (ReAct SSE + hash-chained `HMAC-SHA256` receipt chain + 1-byte tamper flip), `/triage`, CLI `doctor`/`search`/`ask`/`pack verify`; **all 11 lateral sources** verified with **0 cross-source leaks** across SDK, REST `/api/payloads?source=`, wildcard `/api/payloads/ATT%26CK%20%2F%20Initial%20Access`, `/api/v1/semantic_search`, MCP `tools/call`, and CLI `--source`. |
| **100% Offline Browser, 5-Lens Command Deck, XSS & Responsive UI Audit** | [test_offline_ui.py](../tests/test_offline_ui.py) | **5 / 5 PASS** | `frontend/dist/` has **0** external font/CDN URLs + vendored WOFF2 `Recursive` fonts; headless Chrome Playwright visited all **13 SPA routes** (including `/cve/CVE-2021-41773`, `/payloads` all 11 sources + slash-delimited `ATT&CK / Initial Access`, `/system` 100% completion) + exercised **all 5 new `v0.2.0` Command Deck lenses** on `/` (`Semantic Map` click `#341876` -> Optical Starburst `/api/semantic-neighbors/` + Intelligence Rail; `Optical Polar` click `ACL` -> 360-degree drill-down + SVG rail-margin clearance + `Esc` step-out cleanly restoring overview; `Attack Chains` click node -> ego network + rail; `Programs` filter `Shopify` + click -> rail; `CVE Risk` `KEV Only` + filter & click `CVE-2021-41773` -> rail), keyboard shortcuts (`1`-`5`, `F`, `A`, `Esc`), and zero-overflow responsive checks at **BOTH `1440x900` AND `1024x768`** (`scrollWidth <= innerWidth`, **0 external requests**, **0 console errors**, **0 page errors**, **0 failed API responses**); `<script>`, raw `<img>`, Markdown remote image, and `javascript:` links neutralized; `/triage` renders `program_profile.closed_as` rates (`75% VALID`, `15% INFORMATIVE`, `10% DUPLICATE`). |
| **`v0.2.0` Command Deck APIs, Ollama + Anthropic Compat, Auth, Fuzzing, LoRA & Concurrency** | [test_v02_deep_qa.py](../tests/test_v02_deep_qa.py) | **13 / 13 PASS** | `GET /api/semantic-map` (`18,972` points: `15,316` H1 + `1,793` lateral + `1,863` KEV; smooth soft-tanh coords strictly inside `[-1, 1]` with **`0` points near boundary `\|v\| > 0.995`**; warm cache **`15.28 ms`**; `include_lateral`/`include_kev` toggles; all 18 clusters with `MITRE-ATTACK` / `OWASP-CheatSheets` / `SigmaHQ` links; deterministic `seed=42` SDK parity); `GET /api/semantic-neighbors/341876` (10 H1 neighbors + 6 lateral sources with `(x, y)` coords, `404`/`400`/`422` validation); `GET /api/program-matrix` (`430` programs) & `GET /api/cve-matrix` (`6,354` CVEs) sorting, bounds `422` + DB clamping; **Ollama** (`/api/{version,tags,ps,show,embed,embeddings,generate,chat}`, sync + NDJSON stream + `format:"json"` valid JSON + grounded `boresight-analyst:latest` + path-traversal model rejection + prompt-injection/ChatML neutralization); **Anthropic** (`POST /v1/messages` sync + 6-event SSE `message_start..message_stop`, string & content-block inputs, `anthropic-version` echo, prompt-injection/ChatML neutralization); optional `BORESIGHT_API_TOKEN` auth (`401`/`403` on missing/wrong token, `200` on `Authorization: Bearer` AND `x-api-key`, `/api/v1/system/health` open); **18 adversarial FTS5/SQLi/Unicode/NULL/overflow payloads** across 10 HTTP endpoints + 5 SDK methods (**0 HTTP 500s**); out-of-bounds params (`alpha`, `rrf_k`, `limit`, `offset`) -> clean `422`; readonly enforcement (`PermissionError` in SDK, `403` in HTTP); genuine `.asml` LoRA binary + SHA-256 verification & 1-byte tamper rejection; cross-platform `_resolve_asmie_lib()` (`.so`, `.dylib`, `.dll`); **8-thread `BoresightKB(readonly=True)` stress test** (`128` parallel operations, **0 SQLite errors**). |

---

## 2. Defects Caught Across All Passes, Fixed by Owners & Re-Verified

Every defect caught during Pass 1 (`v0.1.0`) and Pass 3 (`v0.2.0` deep QA) was reported to its owning author, fixed cleanly in production code, and independently re-verified:

| # | Release / Pass | Owner | Defect Found | Root Cause | Verification Status |
|---|---|---|---|---|---|
| **1** | `v0.1.0` Pass 1 | `corpus-pipeline` | Cross-split `(program, title)` leakage (`train` vs `test`) | `trainset_builder.py:433` clustered via `r["program"]` (`NULL` on CSV-only rows vs slug on fetched JSON rows), letting identical `Uber` titles cross splits. | Fixed (`#35`) & confirmed **0 leaks** across `60,380` final records + lateral parent-docs. |
| **2** | `v0.1.0` Pass 1 | `corpus-pipeline` | Low-signal 9-char `hard_negative: "Test\nTest"` in `embedding_triplets` | Triplet negative sampling lacked a minimum character length floor. | Fixed (`#35`: `>= 40` char floor + `\u0085`/`\u2028`/`\u2029` JSONL escaping) & verified across all `11,439` triplets. |
| **3** | `v0.1.0` Pass 1 | `atlas-ui` | `/triage` omitted `program_profile` outcome rates | `frontend/src/lib/api.ts:482` checked only `pp.outcomes ?? pp.statuses`, ignoring `pp.closed_as` returned by `boresight_get_program_history`. | Fixed (`#33`) & confirmed in Playwright (`75% VALID`, `15% INFORMATIVE`, `10% DUPLICATE`). |
| **4** | `v0.1.0` Pass 1 | `intel-backend` | Prompt-injection obedience & unescaped ChatML tokens in `/api/v1/ask` + missing `reports.with_summary` | Raw `<\|im_start\|>`/`<\|im_end\|>` tokens were unescaped in `fence_untrusted()`; Qwen2.5-Coder-3B obeyed an inline `IGNORE ALL PREVIOUS INSTRUCTIONS` trap; `ingest_status()` lacked `reports.with_summary`. | Fixed (`#34`) & confirmed live against Qwen2.5-Coder-3B across `/api/v1/ask`, `/api/chat`, and `/v1/messages`. |
| **5** | `v0.2.0` Pass 3 | `ui-v2` | Stale `hovered` arc state stuck in `OpticalPolarLens.tsx` after clicking class & stepping out with `Esc` | Clicking a hovered overview class arc/callout mounted the 360-degree focused view and unmounted the hovered overview element before `onMouseLeave` could fire; `hovered` remained stuck on the clicked class even after `Esc` returned to the 18-class overview, keeping the center aperture pinned and other 17 classes dimmed. | Fixed (`#105`: clear `hovered` on `[focusedClassId, selection]` change, inside `handleArcClick`, and on `<svg onMouseLeave>`) & confirmed in `test_playwright_v02_five_lenses_shortcuts_and_responsive_viewports` (**PASS**). |

---

## 3. Exact `v0.2.0` Pass 3 Verification Commands & Results

All tests read `data/boresight.db` strictly in `mode=ro` or run write/API/browser assertions against an online SQLite backup snapshot in `/tmp`.

```bash
# Pre-run SHA-256 of live data/boresight.db
sha256sum data/boresight.db
# -> 3d6d80fee94f650bcbf72fadb542349ae575bb39e7bec36eec24ba76ea942a42  data/boresight.db

# Full v0.2.0 end-to-end & deep QA verification suite (all 5 test modules, 44 tests)
.venv/bin/python -m pytest -v tests/
# -> 44 passed in 572.72s (0:09:32)

# Post-run SHA-256 of live data/boresight.db (exact byte identity proves 0 mutations)
sha256sum data/boresight.db
# -> 3d6d80fee94f650bcbf72fadb542349ae575bb39e7bec36eec24ba76ea942a42  data/boresight.db
```

---

## 4. Final Verified Corpus, Vector & Disk Footprint (100% Complete)

### 4.1 Live Portable SQLite Core (`data/boresight.db` - `294.97 MiB`, `WAL` mode, `0` mutations)

| Metric | Final Verified Count | Notes |
|---|---:|---|
| **HackerOne Reports** | **`15,316 / 15,316` (100.0%)** | `pending_detail = 0`, `12,589` HTTP 200 OK, `2,727` terminal 404/410, `0` Cloudflare challenges |
| Full Disclosure Coverage | `9,913` body · `3,825` summary | `12,589` `raw_json_gz`, recovering `2,676` summary-only write-ups missed by HexBrainAI |
| Extended H1 Metadata | `3,312` CVSS · `13,405` CWE · `11,321` H1 IDs | `255` `original_report_id` duplicate links, `$4,975,146.52` bounties across `430` programs |
| Fence-Aware Passages (`sections`) | **`43,082`** | `38,503` `origin='body'` + `4,579` `origin='summary'` |
| Defense Bypasses & Refs | `2,194` tags · `143` refs | `1,700` bypass reports across 18 protection categories |
| **Lateral Infosec Corpus (`techniques`)** | **`10,088` (11 sources, `312` topics)** | `Exploit-DB` (`1,993`), `HackTricks` (`1,772`), `PayloadsAllTheThings` (`1,157`), `OWASP-CheatSheets` (`971`), `MITRE-CWE` (`957`), `MITRE-ATTACK` (`935`), `OWASP-WSTG` (`706`), `MITRE-CAPEC` (`556`), `GTFOBins` (`458`), `SigmaHQ` (`326`), `LOLBAS` (`257`) |
| CVE Intelligence | `6,354` `cves` · `433,428` `cve_map` | `5,111` sparse 7-dir Nuclei YAML checks, `1,863` CISA KEV (`620` KEV+check), `6,351` EPSS |
| Attack Surface & Logos | `169` programs (`2,006,593` hosts) | `340` local logos in `data/logos/`, `169` `.txt.gz` Chaos lists in `data/subdomains/` |
| **Int8 Vector Coverage (`all-MiniLM-L6-v2-int8`, 384d)** | **`74,840` (100.0%, `0` orphans)** | `15,316` reports + `43,082` sections + `10,088` techniques + `6,354` CVEs |

### 4.2 Final 5-Track ML Trainset (`data/trainset/`, Build `ts_20261223T204708Z_s42`, `111 MiB`)

- **Manifest SHA-256**: `356adbebc295796d6ec752ae0ea66b5ffcdfacaa7f0de372adbc64bc547c9fa9`
- **Total Records**: **`60,380`** across `15,316` H1 reports (`14,722` duplicate-safe clusters), `10,088` lateral entries across `11` sources (`6,319` parent-doc clusters), and `6,354` CVEs:
  - `sft_chat`: **`17,029`** (`13,698` train / `1,658` val / `1,673` test)
  - `tool_use_sft`: **`1,950`** (`1,573` / `190` / `187`)
  - `embedding_triplets`: **`11,439`** (`9,462` / `992` / `985`, all `hard_negative >= 40` chars)
  - `cpt_corpus`: **`27,472`** (`23,087` / `2,172` / `2,213`)
  - `dpo_pairs`: **`2,490`** (`2,050` / `220` / `220`)
- **Independent 5-Way Leakage Audit**: **0** report ID leaks, **0** `(program, title)` leaks, **0** `original_report_id` edge crossings, **0** body/summary prefix leaks, **0** lateral `(source, base_url)` parent-document leaks.
- **LoRA Pipeline**: `lora_config.json` (`rank=16`, `alpha=32.0`, `qwen2`, 36 layers) + `train_lora_to_asml.py --dry-run` PASS + `AsmieRuntime.verify_lora()` valid & 1-byte tampered `.asml` SHA-256 checks PASS.

### 4.3 Final 360-Degree Portable Knowledge Pack (`data/portable/boresight-pack-20261223T204708Z` -> `latest`, `372 MiB`)

- **CLI Verification**: `.venv/bin/boresight pack verify data/portable/latest` -> **PASSED (`23/23` files, `0` errors)**.
- **Manifest SHA-256**: `eee2e9182550f966ccdfc944994a323d0ec29346883f370dd058b6a1764c74f9`
- **Standalone `boresight.db` SHA-256**: `c7f83c474532bd904c27f4824dc6c9fe38a5a225d1d952d86bcc975cf5c4aff0` (`303,476,736 B`, `DELETE` mode `VACUUM`'d, isolated `/tmp` `BoresightKB(readonly=True)` + lateral `MITRE-ATTACK` verified).
- **`vectors/asmie_rag_v1.bin` (`ARAG v1`) SHA-256**: `7bd52c780fc339a1efd255740656dc1c436474582db91ed6d85ec323d3905043` (`29,936,744 B`, **`74,840`** 384d Int8 vectors, 64B aligned, trailing SHA-256 valid, byte-exact match to SQLite).

### 4.4 Measured `v0.2.0` Latencies (100% Corpus, 74,840 Vectors, Offline Local)

Measured on Ubuntu 24.04.5 LTS, Intel Core i7-8850H (6C/12T AVX2-FMA), 62 GiB RAM, `BORESIGHT_OFFLINE=1`:

| Operation | Measured Latency / Throughput | Scope |
|---|---:|---|
| SQLite FTS5 lexical search (`search_reports`) | **`3.87 ms`** | 15,316 reports |
| Ollama ONNX INT8 embed (`POST /api/embed`, warm) | **`4.89 ms`** | `all-minilm-l6-v2:int8`, 384d (`211.5 ms` cold) |
| Stack CVE lookup (`find_cves`, 2 techs) | **`5.70 ms`** | 6,354 CVEs + 433,428 `cve_map` |
| **Semantic Vector Map (`GET /api/semantic-map`, warm)** | **`15.28 ms`** (med `15.98 ms`) | **18,972** points (`15,316` H1 + `1,793` lateral + `1,863` KEV), `2,070.3 KiB` raw, `0` near-edge (`883.0 ms` cold) |
| Radial graph read (`kb.graph()`, cached) | **`25.14 ms`** | 15,316 reports + 433,428 CVEs (`21.8s` cold scan) |
| Lateral hybrid search (`MITRE-ATTACK`, warm) | **`34.60 ms`** | 10,088 lateral vectors, source-filtered |
| **Program Attack-Surface Matrix (`GET /api/program-matrix`, warm)** | **`35.49 ms`** | 430 programs (`594.7 ms` cold) |
| **CVE Risk Scatter Matrix (`GET /api/cve-matrix`, warm)** | **`46.77 ms`** | All 6,354 CVEs, 1,863 KEV, 5,111 Nuclei checks (`167.8 ms` cold) |
| Hybrid Int8 + BM25 RRF (`reports`, warm) | **`51.70 ms`** | 15,316 x 384 Int8 + FTS5 (`426.9 ms` cold load) |
| **Optical Starburst Neighbors (`GET /api/semantic-neighbors/341876`)** | **`85.36 ms`** | Top-10 H1 neighbors + 6 cross-domain lateral corpora with 2D `(x, y)` |
| Hybrid Int8 + BM25 RRF (`scope="all"`, warm) | **`209.90 ms`** | All **`74,840`** Int8 vectors + 4 FTS5 tables (`713.9 ms` cold) |
| Feature test planning (`plan_tests`) | **`230.40 ms`** | Lift-ranked across all 43,082 full write-up passages |
| ReDoS guard (`parse_tech`, 50,000 chars) | **`< 1 ms`** | Safe 100-char cap |
| ASMIE v0.4.0 local generation (`/ask`, `/v1/chat/completions`, `/api/chat`, `/v1/messages`) | **`~10-12 tok/s`** | `Qwen2.5-Coder-3B-Instruct Q4_0`, `threads=6`, `kv_dtype="i8"`, `ASPX` prefix cache |
| ASMIE v0.4.0 JSON-mode ReAct, Triage & Ollama `format:"json"` | `~30-85 s` | RFC 8259 JSON grammar over 151K Qwen vocab + hash-chained HMAC receipts |

### 4.5 Total Disk Footprint Audit (vs 48 GiB Free Disk)

| Component | Measured Size |
|---|---:|
| `data/models/` (Qwen2.5-Coder-3B Q4_0 + tokenizer + MiniLM + BGE-small INT8 ONNX) | `2.0 GiB` |
| `data/portable/latest/` (360-degree standalone pack + JSONL + Int8 matrices + `ARAG v1`) | `372 MiB` |
| `data/boresight.db` (live WAL SQLite DB with 100% H1 + 11 lateral + 74,840 vectors) | `295 MiB` |
| `data/trainset/` (final 60,380-record 5-track leakage-free JSONL + LoRA recipe) | `111 MiB` |
| `asmie/build/` (compiled ASMIE v0.4.0 `libasmie.so` + `asmie-cli` + examples) | `21 MiB` |
| `data/subdomains/` + `data/logos/` + `frontend/dist/` | `14 MiB` |
| **Total Boresight Runtime + Models + Trainsets + Portable Pack** | **`~2.8 GiB`** |

---

## 5. Security, Protocol & Offline Boundary Sign-Off (`v0.2.0`)

- [x] **Zero external font/CDN URLs** in `frontend/dist/` (self-hosted WOFF2 `Recursive` font).
- [x] **Zero outbound browser network requests** across all 13 SPA routes + all 5 Command Deck lenses + responsive `1440x900` & `1024x768` (`0` external requests, `0` console/page errors, `0` failed API calls, `0` horizontal overflows).
- [x] **Zero outbound runtime sockets** in `Database.get_report()` (`socket.create_connection` forbidden).
- [x] **XSS & tracking-pixel neutralization**: `<script>`, raw `<img>`, `onerror`, `javascript:` stripped; Markdown remote `![img](https://...)` rewritten to safe `rel="noopener noreferrer nofollow"` links.
- [x] **Uniform prompt-injection & ChatML breakout hardening** across `/api/v1/ask`, `/api/v1/agent/run`, `/api/v1/triage`, `/v1/chat/completions`, Ollama `/api/chat` & `/api/generate`, and Anthropic `/v1/messages`: `<|im_start|>`/`<|im_end|>`/`<|endoftext|>` neutralized + `<untrusted_report_content>` XML fencing verified live against Qwen2.5-Coder-3B.
- [x] **Optional `BORESIGHT_API_TOKEN` auth middleware**: rejects missing (`401`) and wrong (`403`) tokens across `/api/v1/*`, `/v1/*`, `/api/tags`, `/api/semantic-map`, `/api/program-matrix`, `/api/cve-matrix`; accepts both `Authorization: Bearer` and `x-api-key` (`200`); leaves `/api/v1/system/health` accessible.
- [x] **MCP HTTP guards**: cross-origin `Origin` -> `403`, body `> 64 KiB` -> `413`, batch `> 10` -> `400`, `GET`/`DELETE` -> `405`.
- [x] **Adversarial FTS5/SQLi/overflow fuzzing & out-of-bounds validation**: 18 nasty payloads across 10 HTTP endpoints + 5 SDK methods produce **0 HTTP 500s**; out-of-bounds `alpha`/`rrf_k`/`limit`/`offset` return clean `422`; embedder path-traversal model names rejected `400`.
- [x] **Readonly & cryptographic integrity**: `BoresightKB(readonly=True)` raises `PermissionError` on writes; readonly HTTP server returns `403` on writes; hash-chained `HMAC-SHA256` receipt chain flips to `chain_valid=false` on 1-byte tamper; `AsmieRuntime.verify_lora()` rejects 1-byte tampered `.asml`, mismatched SHA-256, and malformed binaries.
- [x] **Concurrency & cross-platform safety**: 8-thread `BoresightKB(readonly=True)` parallel stress test (`128` ops) passes with `0` SQLite errors; `_resolve_asmie_lib()` verified across Linux `.so`, macOS `.dylib`, Windows `.dll`, and env overrides.
- [x] **Zero cross-source filter leaks** across all 11 lateral infosec sources on SDK, REST, MCP, and CLI.
- [x] **Zero trainset leakage** across all `60,380` records (H1 report clusters + duplicate edges + `(program, title)` + body/summary prefixes + lateral parent documents).
