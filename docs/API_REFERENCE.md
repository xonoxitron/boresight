# Boresight API & SDK Reference (`v0.7.0`)

Boresight exposes five offline-first programmatic surfaces over a single local SQLite + Int8 vector knowledge base (`BORESIGHT_OFFLINE=1` default, loopback `127.0.0.1:8787`):

1. **REST v1 & Command Deck APIs (`/api/v1/*`, `/api/*`, `/healthz`, `/readyz`, `/metrics`)**
2. **Dual MCP Server (Stdio `boresight mcp-stdio` & Streamable HTTP `POST /api/mcp`, 20 Tools [`--profile full|core`] + 5 `boresight://*` Resources)**
3. **OpenAI-Compatible API (`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`)**
4. **Ollama-Compatible API (`/api/version`, `/api/tags`, `/api/ps`, `/api/show`, `/api/embed`, `/api/embeddings`, `/api/generate`, `/api/chat`)**
5. **Anthropic Messages API (`/v1/messages`, `/v1/messages/count_tokens`) & In-Process Python SDK (`BoresightKB`)**

Machine-readable OpenAPI 3.1 schema: `GET /api/openapi.json` and `GET /api/v1/openapi.json` (self-hosted offline docs page at `GET /api/docs` with zero external CDN links).

---

## 1. Authentication, Scopes, Body Limits & Error Envelopes

### Authentication & Scoped Tokens
When `BORESIGHT_API_TOKEN` or `BORESIGHT_API_TOKENS` is set, every `/api/*` and `/v1/*` route (including `/api/v1/system/health` and `/api/openapi.json`) requires authentication via `Authorization: Bearer <token>` or `x-api-key: <token>`.

- **Legacy single token**: `BORESIGHT_API_TOKEN=<secret>` (grants full admin scope).
- **Scoped multi-token (`BORESIGHT_API_TOKENS`, fail-closed)**: supports zero-downtime key rotation and least-privilege scopes (`read`, `write`, `llm`, `admin`, `private`, or `*`/`all`). Missing secret-file paths or malformed JSON fail closed at startup (exit `1`).
- **RFC 6750 & RFC 9728**: Missing, invalid, or expired tokens return HTTP `401 Unauthorized` (`WWW-Authenticate: Bearer`); valid tokens lacking scope return HTTP `403 Forbidden` (`insufficient_scope`). `GET /.well-known/oauth-protected-resource` returns protected-resource metadata when auth is enabled.
- **Unauthenticated Probes**: Only `GET /healthz` (process liveness, zero host paths) and `GET /readyz` (isolated `probe_executor`, returns `200` when SQLite responds and server is not shutting down, else `503`) bypass auth.

### Streaming Body Caps & Rate Limits
- `/api/mcp`: **`64 KiB`** hard cap (`413`), max **`10`** JSON-RPC batch items (`400`).
- `/api/v1/enrich`, `/api/v1/enrich/diff`, `/api/v1/boresight_enrich_findings`: **`10 MiB`** cap (`413`).
- All other `POST`/`PUT` `/api/*` and `/v1/*` endpoints: **`1 MiB`** cap (`413`).
- Optional token-bucket rate limiter (`BORESIGHT_RATE_LIMIT_RPM`) returns `429` with `Retry-After`.

### Protocol-Scoped Error Envelopes
| Surface | Validation / Client Error | Auth / Unavailable Envelope |
| :--- | :--- | :--- |
| **REST v1 (`/api/v1/*`)** | `{"error": "...", "detail": "..."}` (`400`/`422`) | `{"error": "...", "detail": "..."}` (`401`/`403`/`503`) |
| **OpenAI (`/v1/*`)** | `{"error": {"message", "type", "param", "code"}}` | Same OpenAI error schema |
| **Anthropic (`/v1/messages*`)** | `{"type": "error", "error": {"type": "invalid_request_error", "message": "..."}}` (`400`) | `authentication_error` (`401`), `overloaded_error` (`503`) |
| **Ollama (`/api/*`)** | `{"error": "..."}` (`400`/`404`) | `{"error": "..."}` (`401`/`503`) |
| **MCP (`/api/mcp`)** | JSON-RPC 2.0 `{"jsonrpc": "2.0", "id": ..., "error": {"code": ..., "message": "..."}}` | Origin reject: HTTP `403` (`-32000`); missing resource: `-32002` |

---

## 2. Health, Observability & System Operations

| Method & Path | Auth | Description |
| :--- | :---: | :--- |
| `GET /healthz` | None | Minimal liveness probe (`{"status": "ok"}`, zero host paths). |
| `GET /readyz` | None | Readiness probe verifying SQLite responsiveness (`200` ready / `503` degraded or shutting down). |
| `GET /metrics` | Optional | Zero-egress Prometheus exposition text (`BORESIGHT_METRICS=1`). |
| `GET /api/v1/system/health` | Token (`read`) | Full runtime telemetry: version, `offline_mode`, `sqlite.readonly`, `database.data_at`, `asmie`, `embedder`, `sandbox_layers`, `custom_docs_count`. |
| `GET /api/v1/system/doctor` | Token (`read`) | Runs non-destructive runtime checks (ASMIE, embedder, SQLite integrity, FTS5). |
| `GET /api/v1/system/verify-pack` | Token (`read`) | Verifies local Portable Knowledge Pack manifest & SHA-256 digests when present. |
| `GET /api/v1/system/models` | Token (`read`) | Lists configured LLM & ONNX embedder profiles and local verification state. |
| `GET /api/v1/receipts/verify` | Token (`read`) | Verifies hash-chained `HMAC-SHA256` receipt integrity (`{ok, checked, broken_ids, key_ids}`). |
| `GET /api/v1/ingest/status` | Token (`read`) | Returns live row counts across reports, passages, 11 lateral feeds, CVEs, subdomains, and vectors. |

---

## 3. REST v1 Operator Workflows, Analyst & Engagement APIs

| Method & Path | Scope | Purpose & Key Payload Fields |
| :--- | :---: | :--- |
| `POST /api/v1/hunt` | `read` | 1-command offline Target Attack Dossier: `{"target": "Shopify", "focus": "SSRF", "technologies": ["nginx 1.24"], "limit": 8}`. Returns history, payout quartiles, Chaos hosts, stack CVEs/KEV, playbooks, bypasses, ATT&CK/OWASP/SigmaHQ, `dossier_md`, and `receipt`. |
| `POST /api/v1/enrich` | `read` | Multi-scanner & SBOM enrichment (`auto`, `nuclei`, `burp`, `sarif`, `nmap`, `sbom`, `ebpf-sentinel`, `metamorph`): `{"content": "...", "format": "auto", "fail_on": "kev", "epss_threshold": 50, "limit": 3}`. Rejects XML XXE (`400`) and `> 10 MiB` (`413`). Returns P0-P3 ranked findings, H1 precedents, Nuclei CLI, OWASP fixes, SigmaHQ rules, `markdown`, `sarif`, and `summary`. |
| `POST /api/v1/enrich/diff` | `read` | Compares baseline vs current enriched scan payloads returning `NEW`, `ESCALATED`, `FIXED`, and `PERSISTING` finding deltas (`fail_on`, `epss_threshold_pct`, and `fail_on_new` policy support). |
| `POST /api/v1/triage` | `read`/`llm` | Pre-submission bug bounty triage: `{"title", "description", "program", "weakness", "severity_claim", "cvss_vector", "cvss_score", "template": "h1|bugcrowd|intigriti|jira|ghsa"}`. Works in `mode="deterministic"` even when ASMIE LLM is absent, returning duplicate/informative risk, bounty quartiles, OWASP fixes, and `finding_draft_md`. |
| `POST /api/v1/export/{target}` | `read` | Exports schema-validated `xonoxitron` ecosystem bundles (`metamorph`, `bounty-report-studio`, `ebpf-sentinel`) validated against `docs/schemas/*.v1.json`. |
| `POST /api/v1/ask` | `llm` | Grounded local RAG Q&A streaming SSE events (`context`, `token`, `done`) with inline `#report_id` citations and disconnect cancellation. |
| `POST /api/v1/agent/run` | `llm` | Multi-step ReAct analyst over all 16 tools streaming SSE events (`session`, `status`, `tool_call`, `tool_result`, `token`, `done`) with chained `HMAC-SHA256` receipts. Set `allow_private_docs: true` explicitly to permit ReAct access to private `custom_docs`. |
| `GET /api/v1/agent/sessions/{sid}` | `read` | Returns persisted session messages, tool receipts, and `chain_verification`. |
| `DELETE /api/v1/agent/sessions/{sid}` | `write` | Deletes a persisted session (`403` when `BORESIGHT_READONLY=1`). |
| `GET /api/v1/semantic_search` / `POST` | `read` | Retrieval v3 hybrid Int8 + FTS5 BM25 + exact-ID search across `scope=all|reports|sections|techniques|cves|custom_docs`, optional `source` filter (11 lateral feeds), `mode=hybrid|semantic|lexical`, `rrf_k`, `alpha`. |
| `GET /api/v1/similar/{id}` | `read` | Dense Int8 cosine nearest neighbors + duplicate cluster + fix-regression refs. |
| `GET /api/v1/docs` / `POST` / `DELETE /{slug}` | `read`/`write` | Private engagement Markdown notes (`custom_docs`) with `?q=` FTS5 filtering, tag limits (`<=32` tags), and `source_path` traversal rejection (`400`). |
| `GET /api/v1/engagements` / `POST` / `GET\|PATCH\|DELETE /{slug}` / `POST /{slug}/artifacts` / `POST /{slug}/bundle` | `read`/`write` | Engagement workspace CRUD & signed offline `.zip` evidence bundle export (executive Markdown, print-styled zero-CDN HTML, JSON, SARIF, HMAC receipt ledger, `SHA256SUMS`, `verify_bundle.py`; respects `--readonly` and `BORESIGHT_STATE_DB`). |
| `POST /api/v1/receipts/rotate` | `admin` | Rotates active HMAC receipt signing key atomically (`.receipt_keys.json`) while keeping prior `kid` entries verifiable. |
| `GET /api/v1/{tool}` / `POST` | `read` | Direct REST invocation for any of the 16 canonical `boresight_*` tools. |

---

## 4. 5-Lens Command Deck & Read APIs (`/api/*`)

| Endpoint | Purpose |
| :--- | :--- |
| `GET /api/semantic-map` | Returns 2D PCA soft-tanh coordinates (`[-1, 1]`) for all reports, lateral diamond anchors (`include_lateral=1`), CISA KEV rings (`include_kev=1`), and 18 class centroids. |
| `GET /api/semantic-neighbors/{id}` | Returns top-K Int8 cosine neighbors, duplicate links, and fix-regression edges for starburst rendering. |
| `GET /api/graph` | Full taxonomy graph across 18 classes, weaknesses, and CVE rollups (`data_at`-cached). |
| `GET /api/chains` | Cross-class vulnerability attack chain edges and supporting report IDs. |
| `GET /api/program-matrix` | Aggregated 430-program vulnerability class heatmap and payout totals. |
| `GET /api/program/{handle}` | Lightweight single-program profile matching either `handle` or display `name`. |
| `GET /api/cve-matrix` | Year x EPSS scatter matrix across all 6,354 CVEs (KEV, CVSS, Nuclei check flags). |
| `GET /api/reports`, `/api/bypasses`, `/api/payloads?source=...`, `/api/cves`, `/api/subdomains`, `/api/subdomains/download` | Paginated browse, 18 defense categories, 11 lateral sources, CVE search, and streaming gzip Chaos subdomain export. |

---

## 5. Dual MCP Server (`boresight mcp-stdio` & `POST /api/mcp`)

Supported MCP protocol versions: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`.

### Transport & Session Features
- **Stdio**: `boresight mcp-stdio --readonly` (newline-delimited JSON-RPC 2.0 over stdin/stdout, zero TCP ports).
- **Streamable HTTP**: `POST /api/mcp` with strict scheme+host `Origin` enforcement (`403`), `Mcp-Session-Id` header lifecycle (`DELETE /api/mcp` session teardown), `MCP-Protocol-Version` header validation, `Accept: text/event-stream` progress streaming (`notifications/progress` for `_meta.progressToken` on `hunt`/`enrich`), `notifications/cancelled`, `completion/complete` for program/CVE/class arguments, and `outputSchema` declared on all 16 tools.

### All 16 Read-Only MCP Tools (`boresight_*` + `hexbrain_*` Aliases)
1. `boresight_list_classes`
2. `boresight_search_reports`
3. `boresight_get_report`
4. `boresight_get_testing_playbook`
5. `boresight_get_program_history`
6. `boresight_find_bypasses`
7. `boresight_find_payloads`
8. `boresight_plan_tests`
9. `boresight_find_cves`
10. `boresight_get_attack_surface`
11. `boresight_get_cve`
12. `boresight_semantic_search`
13. `boresight_similar_reports`
14. `boresight_search_custom_docs`
15. `boresight_hunt_target`
16. `boresight_enrich_findings`

### All 5 MCP Resources & Built-In Prompts
- **Static Resources (`resources/list`)**: `boresight://stats`, `boresight://classes`.
- **Resource Templates (`resources/templates/list`)**: `boresight://report/{id}`, `boresight://cve/{id}`, `boresight://program/{name}` (missing resources return JSON-RPC `-32002`).
- **Prompts (`prompts/list`, `prompts/get`)**: `hunt_program`, `check_finding`, `triage_scanner_output`, `analyze_cve`.

---

## 6. Drop-In AI Protocol Endpoints (OpenAI, Ollama, Anthropic)

### OpenAI-Compatible (`/v1/*`)
- `GET /v1/models`: `boresight-analyst` (RAG-grounded), `qwen2.5-coder-3b-instruct` (raw ASMIE), `all-MiniLM-L6-v2`, `bge-small-en-v1.5`.
- `POST /v1/chat/completions`: supports `tools`, `tool_choice`, `tool_calls` (streaming incremental deltas + non-streaming), `role: "tool"`, `response_format` (`json_object`/`json_schema`), `max_completion_tokens`, `stop`, `stream_options: {"include_usage": true}` (trailing `choices: []` usage chunk).
- `POST /v1/embeddings`: returns 384d vectors in `float` or `base64` (`<f4` IEEE-754) with exact WordPiece token counts (`404` on unknown model).

### Ollama-Compatible (`/api/*`)
- `GET /api/version`, `GET /api/tags`, `GET /api/ps`, `POST /api/show` (advertises `"tools"` capability).
- `POST /api/embed` & `POST /api/embeddings`: supports `truncate=false`, real token counts, real `load_duration` ns, `404` on unknown model.
- `POST /api/chat` & `POST /api/generate`: NDJSON streaming + blocking JSON, `tools`/`tool_calls` (streaming emits `done: false` tool-call frame followed by final `done: true` telemetry frame), `format: "json"`, `options.stop`, `options.repeat_penalty`.

### Anthropic Messages API (`/v1/messages*`)
- `POST /v1/messages`: supports `x-api-key` and `anthropic-version`, `tools`, `tool_choice`, `tool_use`/`tool_result`, incremental SSE (`message_start` -> `content_block_start` -> `text_delta`/`input_json_delta` -> `content_block_stop` -> `message_delta` -> `message_stop`), `ASPX` cache metrics (`cache_read_input_tokens`, `cache_creation_input_tokens`), and grounded `citations` blocks on `boresight-*` models.
- `POST /v1/messages/count_tokens`: exact HF Rust Qwen2.5 token count sharing the canonical message/tool prompt builder.

---

## 7. In-Process Python SDK (`BoresightKB`)

```python
import os
os.environ["BORESIGHT_OFFLINE"] = "1"
from boresight.sdk import BoresightKB

with BoresightKB("data/boresight.db", readonly=True) as kb:
    dossier = kb.hunt_target("Shopify", focus="SSRF", technologies=["nginx 1.24"], limit=5)
    enriched = kb.enrich_findings(open("scan.jsonl").read(), fmt="nuclei", fail_on="kev")
    hits = kb.hybrid_search("CVE-2024-3400", scope="all", mode="hybrid", limit=5)
    similar = kb.similar_reports(341876, limit=5)
    cves = kb.find_cves(["apache 2.4.49", "grafana 8.3.0"])
    deck = kb.semantic_map(include_lateral=True, include_kev=True)
```

See runnable examples for every surface in [`../examples/README.md`](../examples/README.md).
