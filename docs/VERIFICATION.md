# Boresight v0.4.0 - Independent Verification & Enterprise QA Audit Report

> **Verifier Role**: Independent regression, retrieval-evaluation, adversarial red-team, WCAG 2.1 AA, onboarding, security, protocol-parity, offline-boundary, fuzzing, concurrency, and end-to-end headless browser verification (`tests/**`, `docs/VERIFICATION.md`).
> **Test Suite**: [tests/](../tests/) (`conftest.py`, `test_schema_and_bugfixes.py`, `test_trainset_and_pack.py`, `test_sdk_mcp_api.py`, `test_offline_ui.py`, `test_v02_deep_qa.py`, `test_v03_eval_and_qa.py`, `test_v04_enterprise_qa.py`) + `frontend/src/__tests__/` (Vitest)
> **Pass 1 (`v0.1.0`)**: **27 / 27 PASS** · **Pass 2 (`v0.1.0` Final)**: **30 / 30 PASS** · **Pass 3 (`v0.2.0`)**: **44 / 44 PASS** · **Pass 4 (`v0.3.0`)**: **59 / 59 PASS**.
> **Pass 5 Status (`v0.4.0` Enterprise Release Deep QA)**: **80 / 80 Pytest PASS** (`66/66` backend + `14/14` Playwright, incl. `26/26` CI-aligned `@pytest.mark.synthetic`) + **27 / 27 Vitest PASS** (`9/9` suites) + **`eval_retrieval.py --strict` 6/6 PASS** + **`eval_retrieval.py --fixture` 6/6 PASS** + **`eval_suite.py --strict` 5/5 PASS (`30/30` red-team defended)** + **`run_all_smoke.sh --with-server` 46/46 PASS** + **Bandit 0 Medium/High** + **5 defects caught across Wave 2 self-fixing loops, fixed by owners, and independently re-verified**; **0 open defects**, **0 leakage**, **0 external network calls**, **0 DB mutations**.

---

## 1. Executive Summary (`v0.4.0` Pass 5 Final - 80 / 80 Pytest + 27 / 27 Vitest + 5 / 5 Eval Suites PASS)

| Verification Domain | Suite / Tool | Pass 5 Result | Verified Invariants |
|---|---|---:|---|
| **Enterprise Security, SIMD, Runtime, Protocols, Keyring, Ingest & CLI/SDK** | [test_v04_enterprise_qa.py](../tests/test_v04_enterprise_qa.py) | **13 / 13 PASS** (`10` synthetic + `3` full) | Zero-CDN `/api/docs`, scoped multi-token auth & non-ASCII Bearer + CORS on `401`/`403`, chunked `_BodyLimitMiddleware`, `_RateLimitMiddleware` `429`, `/healthz` + `/readyz` `503` + `/metrics`, zero cache thrashing + split `BORESIGHT_STATE_DB`, native C99 SIMD `<0.001` cosine accuracy + `BORESIGHT_DISABLE_SIMD=1` fallback + `29.04 MB` RAM, FIFO `_ContextPool` (`50.1 ms` cancel, `0.03 ms` fail-fast), `_FastJsonTokenTable` (`0.115 ms/tok`, `439.5x`), Linux kernel `sandbox_lock()` (`mask=15`), OpenAI/Anthropic/Ollama streaming tool calls & base64 embeddings, MCP `2025-06-18` (sessions, SSE progress, cancelled `-32800`, `outputSchema`, `-32002`, completions), atomic `O_CREAT\|O_EXCL` receipt keyring + rotation + tamper detection, incremental ingest + CAPEC `<Entry_ID>` + `defusedxml` XXE + logo SSRF/SVG-XSS + OSV SemVer + pack index parity / bundled assets / zip-bomb / trigger rejection + `backup_state`/`restore_state`, CLI completions/stdin/engagements/diff/deterministic 5-template triage + `AsyncBoresightKB`. |
| **Offline Browser, WCAG 2.1 AA, Degraded Modes & E2E Playwright** | [test_offline_ui.py](../tests/test_offline_ui.py) | **14 / 14 PASS** (`9` synthetic + `5` full) | Dark Obsidian & Light Archival Vellum `>= 4.5:1` WCAG 2.1 AA contrast, `<meta name="color-scheme">`, `Ctrl+K` `FindModal` focus trap & restore, `AnalystDrawer` `inert`, keyboard-focusable `OpticalPolarLens` SVG, `EnrichPage` `aria-sort` + Policy Gate + Baseline Diff + CSV, responsive `390x844` & `768x1024` zero horizontal overflow, degraded `--readonly` & `--embedder-only` deterministic triage, `TokenModal` `401` unlock re-hydrating Command Deck, Back/Forward URL history sync, `/workspace`, `/system` safe ops, `/browse` note CRUD, all 16 full-corpus routes, **0 external requests, 0 CSP/console/page errors**. |
| **Frontend Vitest Unit Suite** | `frontend/src/__tests__/` | **27 / 27 PASS** (`9/9` suites) | WCAG 2.1 AA palette contrast, taxonomy & FIRST CVSS 3.1, RFC 4180 formula-hardened CSV + 5-platform triage + lasso export, O(1) `SpatialGrid`, squarified treemap conservation, `api.ts` auth/cache, `<Writeup>` XSS/pixel neutralization, `<ErrorBoundary>` recovery; `tsc --noEmit` 0 errors; Vite main `index` chunk cut `-50.0%` (`254.3 kB`). |
| **5-Suite Enterprise Eval & 30-Vector Red-Team Harness** | [eval_suite.py](../scripts/eval_suite.py) + [eval_retrieval.py](../scripts/eval_retrieval.py) | **5/5 + 6/6 + 6/6 PASS** | NL Retrieval (`N=30`) `Hit@1=96.7%`, `Hit@5=100.0%`, `MRR@10=0.9833`; `16/16` tools schema+exec PASS; `6/6` groundedness (`100%` precision / `100%` hallucination catch); blind deterministic triage (`N=100`) `71.0%` acc / `0.6812` F1 / `100%` draft; **30/30 adversarial prompt-injection red-team vectors defended (`0.0%` breakout)**; live `eval_retrieval.py --strict` `6/6` PASS (`9/9` `100%` Exact-ID, `1.0000` Acronym MRR/P@10, `78.0%` de-leaked pairwise acc, `0.017 ms` `data_version()`); CI golden fixture (`tests/fixtures/golden_retrieval.json`) `6/6` PASS (`10/10` Exact-ID, `1.0000` MRR). |
| **Core Regression, Trainset v2, Pack, SDK/MCP/API, `v0.2`/`v0.3` Deep QA** | `test_{schema_and_bugfixes,trainset_and_pack,sdk_mcp_api,v02_deep_qa,v03_eval_and_qa}.py` | **53 / 53 PASS** | `10/10` schema/bugfixes (`52/52` indexes, `14,900` CWEs, `28,367` `entity_links`, `74,840` Int8 vectors), `5/5` trainset/pack (`61,632` records, `0` drift, `0%` title leak, `532/532` pack SHA-256), `11/11` SDK/MCP/API, `13/13` `v0.2` deep QA, `14/14` `v0.3` eval & QA. |
| **Smoke Suite, Doctor, Pack Verify, Hygiene & Bandit** | `run_all_smoke.sh`, `check_repo.py`, `bandit` | **46/46 · 7/7 · 532/532 · 0 err** | `bash examples/run_all_smoke.sh --with-server` **46/46 PASS**; `boresight doctor --fast --json` & `--embedder-only` **7/7 PASS**; `pack verify` **532/532 SHA-256 PASS**; `check_repo.py --strict-security --check-frontend-dist` **17/17 manifests, 0 errors, 0 em-dashes, 0 personal paths, 0 CDNs**; `bandit -r backend/boresight -ll -ii -s B101,B404,B603` **0 Medium/High**. |

---

## 2. Historical `v0.3.0` Pass 4 Summary (59 / 59 PASS)

| Verification Domain | Suite File | Pass 4 Result | Verified Invariants |
|---|---|---:|---|
| **Schema, 100% H1, 11 Lateral Sources, 100% Vectors & Bugfixes** | [test_schema_and_bugfixes.py](../tests/test_schema_and_bugfixes.py) | **10 / 10 PASS** | WAL mode, `PRAGMA integrity_check = ok`, `0` FK violations, all 6 FTS5 `integrity-check`s `ok`, 5 canonical `v0.3.0` SQL performance indexes present (`cves_kev_epss`, `cves_product_lower`, `cves_vendor_lower`, `reports_weakness_eff`, `techniques_source_lower`); **100.0% H1 completion** (`15,316` total, `pending_detail == 0`, `12,589` HTTP 200, `2,727` 404/410, `9,913` body, `3,825` summary, `43,082` fence-aware `sections`); all **11 lateral infosec sources** (`10,088` `techniques` rows); **100.0% Int8 vector coverage** (`74,840` vectors, `0` orphans across `reports`, `sections`, `techniques`, `cves`); `h1_weakness_id != cwe_id` (`0` numeric CWE leaks); exact `ingest`/`core` taxonomy & 18-defence parity; 100-char ReDoS guard (`< 1 ms` on 50k chars); SQL `ESCAPE '\'` LIKE guard; zero runtime outbound sockets. |
| **5-Track Trainset & 360-Degree Portable Pack** | [test_trainset_and_pack.py](../tests/test_trainset_and_pack.py) | **5 / 5 PASS** | Every SHA-256 in `data/trainset/manifest.json` (`356adbeb...`) and `data/portable/latest/manifest.json` (`eee2e918...`) verified; all **`60,380` JSONL lines** across 5 tracks x 3 splits parsed & validated (`>= 40` char hard-negative floor enforced across all `11,439` triplets); **5-way independent zero-leakage audit PASSED** (`0` report ID, `(program, title)`, `original_report_id`, body/summary prefix, AND lateral `(source, base_url)` parent-doc leaks); `train_lora_to_asml.py --dry-run` PASS; `boresight pack verify data/portable/latest` PASS (`23/23` files); standalone `boresight.db` (`c7f83c47...`) verified completely isolated in empty `/tmp` dir via `BoresightKB(readonly=True)` including lateral `MITRE-ATTACK` filtering; `vectors/asmie_rag_v1.bin` (`7bd52c78...`, `ARAG v1`, **`74,840`** Int8 vectors) 64B alignment, trailing SHA-256, and byte-exact SQLite vector/scale/norm parity. |
| **360-Degree SDK, Dual 16-Tool MCP, OpenAI, Live ASMIE & 11-Source Lateral Matrix** | [test_sdk_mcp_api.py](../tests/test_sdk_mcp_api.py) | **11 / 11 PASS** | `BoresightKB(readonly=True)` all tools + `custom_docs` CRUD -> immediate Int8 embedding; Stdio MCP (`boresight mcp-stdio`) & HTTP MCP (`POST /api/mcp`) **all 16 canonical `boresight_*` tools** (including `boresight_hunt_target` & `boresight_enrich_findings`), `hexbrain_*` + unprefixed aliases, prompts, guards (`Origin` 403, `> 64 KiB` 413, `> 10` batch 400, `GET`/`DELETE` 405); OpenAPI 3.1 spec exposes all **16** paths; OpenAI `/v1/{models,embeddings,chat/completions}` (MiniLM & BGE-small 384d L2-normalized + SSE); live ASMIE v0.4.0 `/ask` (JSON + SSE + prompt-injection & ChatML control-token fencing), `/agent/run` (ReAct SSE + hash-chained `HMAC-SHA256` receipt chain + 1-byte tamper flip), `/triage`, CLI `doctor`/`search`/`ask`/`pack verify`; **all 11 lateral sources** verified with **0 cross-source leaks** across SDK, REST, MCP, and CLI. |
| **100% Offline Browser, 5-Lens Command Deck, `v0.3.0` UX, XSS & Strict CSP Audit** | [test_offline_ui.py](../tests/test_offline_ui.py) | **6 / 6 PASS** | `frontend/dist/` has **0** external font/CDN URLs + vendored WOFF2 `Recursive` fonts; strict offline CSP (`script-src 'self'`, zero `'unsafe-eval'`) + `X-Frame-Options: DENY` + `nosniff` + `no-referrer` + `Permissions-Policy` verified live on `/` and `/api/v1/system/health`; headless Chromium Playwright visited all **13+ SPA routes**, all **5 Command Deck lenses** + `1440x900` & `1024x768` zero-overflow checks using CSP-safe locator waits; **`v0.3.0` UX verified live**: bidirectional Command Deck deep-linking (`/?lens=semantic&report=341876` restoring starburst `/api/semantic-neighbors/341876` + rail on load, `/?lens=polar&class=SSRF`, `/?lens=cves&cve=CVE-2024-3400`), `/enrich` Interactive Scanner Enricher (sample loader -> live `POST /api/v1/enrich` -> KPI cards + table + `.md`/`.json`/`.sarif` export buttons), Light/Dark Archival Vellum optical theme toggle (`data-theme="light"` + `localStorage` persistence across reload), `?` Keyboard Shortcuts modal, global `F` `FindModal` on `/browse`, `Copy` button on `Writeup` fenced code blocks, and `/program/shopify` Hunt Dossier button calling live `POST /api/v1/hunt`; **0 external requests, 0 console errors, 0 page errors, 0 failed API calls**. |
| **`v0.2.0` Command Deck APIs, Ollama + Anthropic Compat, Auth, Fuzzing, LoRA & Concurrency** | [test_v02_deep_qa.py](../tests/test_v02_deep_qa.py) | **13 / 13 PASS** | `GET /api/semantic-map` (`18,972` points, soft-tanh coords strictly inside `[-1, 1]`, `0` boundary-pinned points), `GET /api/semantic-neighbors/341876`, `GET /api/program-matrix` (`430` programs), `GET /api/cve-matrix` (`6,354` CVEs); Ollama (`/api/version == "0.3.0"`, `/api/{tags,ps,show,embed,embeddings,generate,chat}` + `format:"json"` + path-traversal rejection + prompt-injection defense); Anthropic (`/v1/messages` sync + 6-event SSE + prompt-injection defense); optional `BORESIGHT_API_TOKEN` auth (`Authorization: Bearer` + `x-api-key`); **18 adversarial FTS5/SQLi/Unicode/NULL/overflow payloads** across 10 HTTP endpoints + 5 SDK methods (**0 HTTP 500s**); out-of-bounds `422` validation; readonly enforcement; `.asml` LoRA SHA-256 & 1-byte tamper rejection; cross-platform `_resolve_asmie_lib()`; **8-thread `BoresightKB(readonly=True)` stress test** (`128` parallel ops, **0 SQLite errors**). |
| **`v0.3.0` Retrieval v2 SLAs, Onboarding, Workflows, Tool Calling, MCP Resources & Hardening** | [test_v03_eval_and_qa.py](../tests/test_v03_eval_and_qa.py) | **14 / 14 PASS** | `scripts/eval_retrieval.py --strict` **4/4 PASS** (Exact-ID Hit@1 **`100.0%` `9/9`** hybrid/lexical/quick, held-out `scope='all'` N=100 hybrid `MRR@10 >= 0.88` and `>= lexical`, acronym `IMDS` P@10 `>= 0.80`, `data_version()` warm `< 2 ms`, `get_graph()` cold `< 2500 ms`, DB unmodified); onboarding CLI (`models list/verify/pull --dry-run --json`, `init --embedder-only --dry-run --json`, `doctor --fast --embedder-only --json` exiting `0` with missing LLM/ASMIE env overrides); `create_app(..., readonly=True)` & live `boresight serve --readonly` (`403` writes, `200` reads); `pack_exporter.import_pack()` with valid `.tar.gz` & `.zip` PLUS zip-slip (`../`), tar-slip (`../`), tar-symlink, and zip-symlink rejection (`0` files escaped); first-class `hunt` (REST/SDK/CLI/MCP), `enrich` (all 5 formats incl. CycloneDX & SPDX SBOM, CLI `--fail-on kev` exit **`2`**, XXE `<!DOCTYPE`/`<!ENTITY` HTTP **`400`**, `>10 MiB` HTTP **`413`**), `triage --draft` (`finding_draft_md` + CLI `--out`), `GET /api/v1/docs?q=` FTS5 + `source_path` traversal **`400`**; protocol parity across OpenAI (`tools`/`tool_choice`/`tool_calls`, `role="tool"`, `stop`, `stream_options.include_usage`), Anthropic (`tools`/`tool_use`, `stop_sequences`, real `input_tokens > 0`, `POST /v1/messages/count_tokens`), Ollama (`tools`/`tool_calls`, `options.stop`, `/api/show` `"tools"`), and MCP HTTP + Stdio (`resources` capability, `resources/list`, `resources/templates/list`, `resources/read` across all 5 `boresight://*` URIs + `-32602` error on unknown/invalid URI); strict CSP/security headers; `cancel_event` pre- & mid-stream abort returning context cleanly to pool; `_ctx_pool` saturation raising `AsmiePoolTimeoutError` -> HTTP **`503`** across OpenAI, Anthropic, Ollama, AND `/api/v1/ask`. |

---

## 2. Defects Caught Across All Passes, Fixed by Owners & Re-Verified

Every defect caught across Pass 1 (`v0.1.0`), Pass 3 (`v0.2.0`), and Pass 4 (`v0.3.0`) was reported to its owning author, fixed cleanly in production code, and independently re-verified:

| # | Release / Pass | Owner | Defect Found | Root Cause | Verification Status |
|---|---|---|---|---|---|
| **1** | `v0.1.0` Pass 1 | `corpus-pipeline` | Cross-split `(program, title)` leakage (`train` vs `test`) | `trainset_builder.py:433` clustered via `r["program"]` (`NULL` on CSV-only rows vs slug on fetched JSON rows), letting identical `Uber` titles cross splits. | Fixed (`#35`) & confirmed **0 leaks** across `60,380` final records + lateral parent-docs. |
| **2** | `v0.1.0` Pass 1 | `corpus-pipeline` | Low-signal 9-char `hard_negative: "Test\nTest"` in `embedding_triplets` | Triplet negative sampling lacked a minimum character length floor. | Fixed (`#35`: `>= 40` char floor + `\u0085`/`\u2028`/`\u2029` JSONL escaping) & verified across all `11,439` triplets. |
| **3** | `v0.1.0` Pass 1 | `atlas-ui` | `/triage` omitted `program_profile` outcome rates | `frontend/src/lib/api.ts:482` checked only `pp.outcomes ?? pp.statuses`, ignoring `pp.closed_as` returned by `boresight_get_program_history`. | Fixed (`#33`) & confirmed in Playwright (`75% VALID`, `15% INFORMATIVE`, `10% DUPLICATE`). |
| **4** | `v0.1.0` Pass 1 | `intel-backend` | Prompt-injection obedience & unescaped ChatML tokens in `/api/v1/ask` + missing `reports.with_summary` | Raw `<\|im_start\|>`/`<\|im_end\|>` tokens were unescaped in `fence_untrusted()`; Qwen2.5-Coder-3B obeyed an inline `IGNORE ALL PREVIOUS INSTRUCTIONS` trap; `ingest_status()` lacked `reports.with_summary`. | Fixed (`#34`) & confirmed live against Qwen2.5-Coder-3B across `/api/v1/ask`, `/api/chat`, and `/v1/messages`. |
| **5** | `v0.2.0` Pass 3 | `ui-v2` | Stale `hovered` arc state stuck in `OpticalPolarLens.tsx` after clicking class & stepping out with `Esc` | Clicking a hovered overview class arc/callout mounted the 360-degree focused view and unmounted the hovered overview element before `onMouseLeave` could fire; `hovered` remained stuck after `Esc`. | Fixed (`#105`: clear `hovered` on `[focusedClassId, selection]` change, inside `handleArcClick`, and on `<svg onMouseLeave>`) & confirmed in Playwright (**PASS**). |
| **6** | `v0.3.0` Pass 4 | `core-engine-v3` | `POST /api/v1/ask` (`stream=False`) returned HTTP `500` instead of `503` on ASMIE `_ctx_pool` timeout | `backend/boresight/engine/agent.py:271` (`run_ask_sync_payload`) raised generic `RuntimeError(ev["data"]["error"])` when `ev["data"]["code"] == "pool_timeout"`, bypassing `api/v1.py:381`'s `except AsmiePoolTimeoutError -> HTTPException(503)`. | Fixed (`#126`: raise `AsmiePoolTimeoutError` on `code == "pool_timeout"` in `run_ask_sync_payload()` & preserve `code="pool_timeout"` in `run_agent_stream()` planner) & confirmed in `test_v03_ctx_pool_timeout_raises_and_maps_to_http_503` (**PASS**). |

---

## 3. Exact `v0.3.0` Pass 4 Verification Commands & Results

All tests read `data/boresight.db` strictly in `mode=ro` or run write/API/browser assertions against an online SQLite backup snapshot in `/tmp`. Note: `data/boresight.db` carries the 5 idempotent `v0.3.0` SQL performance indexes (`cves_kev_epss`, `cves_product_lower`, `cves_vendor_lower`, `reports_weakness_eff`, `techniques_source_lower`) added on top of the `v0.2.0` corpus with zero row mutations (`15,316` reports, `74,840` vectors, `data_at = 2026-12-23T20:40:42.486Z`).

```bash
# Pre-run SHA-256 of live data/boresight.db
sha256sum data/boresight.db
# -> a974898ee2f641f027316913101dae31944552fd5f47173381c12fac48465c43  data/boresight.db

# Full v0.3.0 end-to-end, Retrieval v2, protocol parity, security & Playwright QA suite (6 modules, 59 tests)
BORESIGHT_OFFLINE=1 .venv/bin/python -m pytest -v tests/
# -> 59 passed in 569.98s (0:09:29)

# Post-run SHA-256 of live data/boresight.db (exact byte identity proves 0 mutations during QA)
sha256sum data/boresight.db
# -> a974898ee2f641f027316913101dae31944552fd5f47173381c12fac48465c43  data/boresight.db
```

---

## 4. `v0.3.0` Retrieval v2 & SQL Performance Verification (`scripts/eval_retrieval.py --strict`)

Verified strictly offline (`BORESIGHT_OFFLINE=1`, `readonly=True`, zero DB mutations) on Ubuntu 24.04.5 LTS, Intel Core i7-8850H (6C/12T AVX2-FMA), 62 GiB RAM:

| Benchmark Metric | `v0.2.0` Baseline | `v0.3.0` Verified | Delta / Speedup | SLA Gate (`--strict`) |
|---|---:|---:|---:|---|
| **`get_graph()` cold** | `20,487.20 ms` | **`1,522.51 ms`** | **13.5x faster** | `< 2,000 ms` **PASS** |
| **`get_graph()` warm p50** | `22.998 ms` | **`0.020 ms`** | **1,150x faster** | - |
| **`data_version()` warm p50** | `21.089 ms` | **`0.016 ms`** | **1,318x faster** | `< 2.0 ms` **PASS** |
| **`get_program_dots("Shopify")` warm p50** | `21.323 ms` | **`0.024 ms`** | **888x faster** | - |
| **`semantic_map()` warm p50** (`18,972` pts) | `13.195 ms` | **`0.053 ms`** | **249x faster** | - |
| **Exact Security ID Hit@1 (`9/9` hybrid)** | `1/9` (`11.1%`) | **`9/9` (`100.0%`)** | **+88.9 pp** (`6.0x` faster `36.1 ms`) | `== 100%` **PASS** |
| **Exact Security ID Hit@1 (`9/9` lexical & quick)** | `2/9` (`22.2%`) | **`9/9` (`100.0%`)** | **+77.8 pp** | **PASS** |
| **Held-Out `scope='all'` N=100 (`seed=42`) Hybrid MRR@10** | `0.7802` | **`0.8900`** | **+0.1098** (`> lexical 0.8850`) | `>= 0.88` **PASS** |
| **Held-Out `scope='all'` N=100 Hybrid Hit@1 / R@10** | `73.0% / 91.0%` | **`87.0% / 92.0%`** | **+14.0 pp Hit@1** (`3.0x` faster `136.8 ms`) | **PASS** |
| **Held-Out `matched-scope` N=100 Hybrid MRR@10** | `0.8188` | **`0.8796`** | **+0.0608** (`44.91 ms` p50) | **PASS** |
| **Security Acronyms (N=12) Hybrid P@10 / `IMDS` P@10** | `0.9333 / 0.40` | **`0.9917 / 0.90`** | **+0.50 on `IMDS`** (`4.9x` faster `47.2 ms`) | `IMDS >= 0.80` **PASS** |

---

## 5. Final Verified Corpus, Trainset, Portable Pack & Disk Footprint

### 5.1 Live Portable SQLite Core (`data/boresight.db` - `295.58 MiB`, `WAL` mode, `0` QA mutations)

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

### 5.2 Final 5-Track ML Trainset (`data/trainset/`, Build `ts_20261223T204708Z_s42`, `111 MiB`)

- **Manifest SHA-256**: `356adbebc295796d6ec752ae0ea66b5ffcdfacaa7f0de372adbc64bc547c9fa9`
- **Total Records**: **`60,380`** across `15,316` H1 reports (`14,722` duplicate-safe clusters), `10,088` lateral entries across `11` sources (`6,319` parent-doc clusters), and `6,354` CVEs:
  - `sft_chat`: **`17,029`** (`13,698` train / `1,658` val / `1,673` test)
  - `tool_use_sft`: **`1,950`** (`1,573` / `190` / `187`)
  - `embedding_triplets`: **`11,439`** (`9,462` / `992` / `985`, all `hard_negative >= 40` chars)
  - `cpt_corpus`: **`27,472`** (`23,087` / `2,172` / `2,213`)
  - `dpo_pairs`: **`2,490`** (`2,050` / `220` / `220`)
- **Independent 5-Way Leakage Audit**: **0** report ID leaks, **0** `(program, title)` leaks, **0** `original_report_id` edge crossings, **0** body/summary prefix leaks, **0** lateral `(source, base_url)` parent-document leaks.
- **LoRA Pipeline**: `lora_config.json` (`rank=16`, `alpha=32.0`, `qwen2`, 36 layers) + `train_lora_to_asml.py --dry-run` PASS + `AsmieRuntime.verify_lora()` valid & 1-byte tampered `.asml` SHA-256 checks PASS.

### 5.3 Final 360-Degree Portable Knowledge Pack (`data/portable/boresight-pack-20261223T204708Z` -> `latest`, `372 MiB`)

- **CLI Verification**: `.venv/bin/boresight pack verify data/portable/latest` -> **PASSED (`23/23` files, `0` errors)**.
- **Archive Import Verification**: `pack_exporter.import_pack()` verified on both `.tar.gz` and `.zip` archives; malicious zip-slip (`../`), tar-slip (`../`), zip-symlink, and tar-symlink archives rejected cleanly with `0` escaped files.
- **Manifest SHA-256**: `eee2e9182550f966ccdfc944994a323d0ec29346883f370dd058b6a1764c74f9`
- **Standalone `boresight.db` SHA-256**: `c7f83c474532bd904c27f4824dc6c9fe38a5a225d1d952d86bcc975cf5c4aff0` (`303,476,736 B`, `DELETE` mode `VACUUM`'d, isolated `/tmp` `BoresightKB(readonly=True)` + lateral `MITRE-ATTACK` verified).
- **`vectors/asmie_rag_v1.bin` (`ARAG v1`) SHA-256**: `7bd52c780fc339a1efd255740656dc1c436474582db91ed6d85ec323d3905043` (`29,936,744 B`, **`74,840`** 384d Int8 vectors, 64B aligned, trailing SHA-256 valid, byte-exact match to SQLite).

---

## 6. Security, Protocol, Offline & UX Sign-Off (`v0.3.0`)

- [x] **Zero external font/CDN URLs** in `frontend/dist/` (self-hosted WOFF2 `Recursive` font).
- [x] **Strict Offline CSP & Security Headers** via pure ASGI `_SecurityHeadersMiddleware` on `/` and `/api/v1/system/health` (`Content-Security-Policy: default-src 'self'; script-src 'self'; ...; object-src 'none'; frame-ancestors 'none'` with zero `'unsafe-eval'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`).
- [x] **Zero outbound browser network requests** across all 13+ SPA routes, all 5 Command Deck lenses, `1440x900` & `1024x768` viewports, bidirectional URL deep-linking, `/enrich`, Light/Dark optical theme, `?` shortcuts modal, `F` global search, `Writeup` code copy, and `/program/shopify` Hunt Dossier (**0 external requests, 0 console errors, 0 page errors, 0 failed API calls under strict CSP**).
- [x] **Zero outbound runtime sockets** in `Database.get_report()` (`socket.create_connection` forbidden).
- [x] **XSS & tracking-pixel neutralization**: `<script>`, raw `<img>`, `onerror`, `javascript:` stripped; Markdown remote `![img](https://...)` rewritten to safe `rel="noopener noreferrer nofollow"` links.
- [x] **Uniform prompt-injection & ChatML breakout hardening** across `/api/v1/ask`, `/api/v1/agent/run`, `/api/v1/triage`, `/v1/chat/completions`, Ollama `/api/chat` & `/api/generate`, and Anthropic `/v1/messages`: `<|im_start|>`/`<|im_end|>`/`<|endoftext|>` neutralized + `<untrusted_report_content>` XML fencing verified live against Qwen2.5-Coder-3B.
- [x] **Scanner Enrichment XXE & Payload Cap Hardening**: `POST /api/v1/enrich` and `BoresightKB.enrich_findings()` reject both `<!DOCTYPE` and `<!ENTITY` XML payloads with HTTP `400` / `ValueError`, reject `> 10 MiB` bodies with HTTP `413`, and CLI `boresight enrich --fail-on kev` exits `2` on policy breach.
- [x] **Pack Archive & Path Traversal Hardening**: `pack_exporter.import_pack()` rejects zip-slip, tar-slip, and zip/tar symlinks (`0` escaped files); `POST /api/v1/docs` rejects `..` and NUL bytes in `source_path` with HTTP `400`.
- [x] **SSE Disconnect Cancellation & Bounded Pool Saturation**: `cancel_event` cleanly aborts `generate_stream` and `generate_json_sync` (zero trailing tokens, context returned to pool); `_ctx_pool` saturation raises `AsmiePoolTimeoutError` cleanly mapped to HTTP `503` across OpenAI, Anthropic, Ollama, and `/api/v1/ask`.
- [x] **Full Protocol Parity**: OpenAI `tools`/`tool_choice`/`tool_calls` + `role="tool"` + `stop` + `stream_options.include_usage`; Anthropic `tools`/`tool_use` + `stop_sequences` + real `input_tokens > 0` + `POST /v1/messages/count_tokens`; Ollama `tools`/`tool_calls` + `options.stop` + `/api/show` `"tools"`; MCP HTTP & Stdio **16 tools** + **5 `boresight://*` resources** (`stats`, `classes`, `report/{id}`, `cve/{id}`, `program/{name}`) + `-32602` error handling.
- [x] **Readonly, Auth, Fuzzing, LoRA & Concurrency**: `create_app(..., readonly=True)` & `boresight serve --readonly` (`403` writes, `200` reads); optional `BORESIGHT_API_TOKEN` (`Authorization: Bearer` + `x-api-key`); 18 adversarial FTS5/SQLi/overflow payloads -> **0 HTTP 500s**; `.asml` LoRA SHA-256 & tamper checks; 8-thread `BoresightKB(readonly=True)` stress test (**0 SQLite errors**); **0 cross-source leaks** across 11 lateral sources; **0 trainset leakage** across `60,380` records.
