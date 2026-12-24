# 05: OpenAI-Compatible (`/v1/*`), REST v1 & SSE Examples

Boresight's single local server (`boresight serve`) exposes three HTTP surfaces on `http://127.0.0.1:8787` with **zero cloud calls** (`BORESIGHT_OFFLINE=1`):

1. **OpenAI-Compatible API (`/v1/*`)**:
   - `GET /v1/models`: lists local LLM models (`boresight-analyst` RAG-grounded and `qwen2.5-coder-3b-instruct` raw bare-metal) plus offline ONNX INT8 embedders (`all-MiniLM-L6-v2` and `bge-small-en-v1.5`)
   - `POST /v1/chat/completions`: supports both blocking JSON and OpenAI SSE streaming (`stream: true`)
   - `POST /v1/embeddings`: returns 384-dim L2-normalized vectors via offline ONNX Runtime INT8
2. **REST v1 & SSE Streaming API (`/api/v1/*`)**:
   - `POST /api/v1/ask`: RAG-grounded Q&A streaming `context`, `token`, `done` SSE events
   - `POST /api/v1/agent/run`: multi-step ReAct agent using ASMIE `json_mode=True` constrained decoding + hash-chained `HMAC-SHA256` tool receipts (`session`, `status`, `tool_call`, `tool_result`, `token`, `done`)
   - `GET /api/v1/agent/sessions/{session_id}`: inspects persisted session messages, receipts, and cryptographic `chain_verification`
   - `POST /api/v1/triage`: pre-submission bug bounty triage (duplicate risk, informative risk, program rejection profile, nearest neighbors, ASMIE impact-strengthening steps)
   - `POST /api/v1/hunt`, `POST /api/v1/enrich`, `POST /api/v1/enrich/diff`: 1-command target dossiers, 5-format scanner/SBOM enrichment & baseline scan diffing
   - `GET|POST /api/v1/semantic_search`, `GET /api/v1/similar/{id}`, `GET|POST /api/v1/{tool}` (all 16 tools), `GET|POST /api/v1/docs`, `GET|POST /api/v1/engagements`, `GET /api/v1/receipts/verify`, `GET /api/v1/system/health`, `GET /healthz`, `GET /readyz`, `GET /api/v1/ingest/status`, `GET /api/v1/openapi.json`
3. **Atlas Read APIs (`/api/*`)**:
   - `GET /api/graph`, `GET /api/chains`, `GET /api/reports`, `GET /api/bypasses`, `GET /api/payloads?source=...`, `GET /api/cves`, `GET /api/subdomains`

---

## Start the Local Server

```bash
.venv/bin/boresight serve --host 127.0.0.1 --port 8787
```

All scripts accept `--base-url http://127.0.0.1:8787` (or `BORESIGHT_URL=...`) and optional `--token` (or `BORESIGHT_API_TOKEN=...`).

---

## Scripts in This Folder

### 1. OpenAI Drop-In Chat & RAG (`01_openai_chat_and_rag.py`)
Calls `/v1/models` and `/v1/chat/completions` with `httpx` (no `openai` package required - includes the commented 5-line `openai.OpenAI(...)` equivalent inside the script):

```bash
# Grounded RAG analyst (streaming SSE tokens)
.venv/bin/python examples/05_openai_and_rest/01_openai_chat_and_rag.py \
  --model boresight-analyst --stream --max-tokens 160

# Raw bare-metal ASMIE Qwen2.5-Coder-3B completion (non-streaming)
.venv/bin/python examples/05_openai_and_rest/01_openai_chat_and_rag.py \
  --model qwen2.5-coder-3b-instruct --max-tokens 120 \
  --prompt "Write a 3-bullet checklist for validating webhook URLs against SSRF."
```

### 2. OpenAI Drop-In Local Embeddings (`02_openai_embeddings.py`)
Compares `all-MiniLM-L6-v2` and `bge-small-en-v1.5` 384d vectors via `/v1/embeddings` and ranks candidate vulnerability write-ups by cosine similarity:

```bash
.venv/bin/python examples/05_openai_and_rest/02_openai_embeddings.py
```

### 3. Live SSE `/api/v1/ask` & ReAct `/api/v1/agent/run` (`03_local_ask_and_react_agent.py`)
Streams tokens, ReAct tool calls, `tok/s` telemetry, and verifies the hash-chained `HMAC-SHA256` receipt chain via `/api/v1/agent/sessions/{sid}`:

```bash
# Fast grounded Q&A stream
.venv/bin/python examples/05_openai_and_rest/03_local_ask_and_react_agent.py \
  --mode ask --max-tokens 140

# Multi-step ReAct agent + HMAC receipt chain verification
.venv/bin/python examples/05_openai_and_rest/03_local_ask_and_react_agent.py \
  --mode agent --max-steps 1 --max-tokens 160 --program Shopify
```

### 4. Pre-Report Triage Instrument (`04_prereport_triage.py`)
Submits a draft bug bounty finding to `POST /api/v1/triage` and prints duplicate risk, informative/N/A risk, program rejection trends, nearest disclosed neighbors, and ASMIE strengthening steps:

```bash
.venv/bin/python examples/05_openai_and_rest/04_prereport_triage.py \
  --program Shopify --weakness SSRF --severity high
```

### 5. Runnable `curl` Cheatsheet (`05_curl_cheatsheet.sh`)
Executes 11 real `curl` recipes covering `/api/v1/system/health`, `/api/v1/ingest/status`, `/api/graph`, `/api/payloads?source=MITRE-ATTACK`, `/api/v1/semantic_search`, `/api/v1/similar/341876`, `/api/v1/plan_tests`, `/api/v1/find_cves`, `/v1/models`, `/v1/embeddings`, and `/api/mcp`:

```bash
./examples/05_openai_and_rest/05_curl_cheatsheet.sh --base-url http://127.0.0.1:8787
```
