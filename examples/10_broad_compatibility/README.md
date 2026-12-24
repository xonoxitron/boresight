# 10 - Broad Ecosystem Compatibility & Integrations (`v0.4.0`)

Boresight (`v0.4.0`) speaks every major local AI protocol (including incremental streaming function/tool calling across OpenAI, Anthropic, and Ollama, Anthropic `/v1/messages/count_tokens`, and MCP `2025-06-18` `boresight://*` resources), native binary vector formats, and pentest/SBOM enrichment pipelines out of the box while maintaining a **100% offline runtime boundary (`BORESIGHT_OFFLINE=1`, zero outbound sockets)**.

Point your existing chat UI, coding assistant, agent framework, Rust binary, vulnerability scanner, or CI runner at `http://127.0.0.1:8787` (or directly at `data/boresight.db` / `data/portable/latest/vectors/asmie_rag_v1.bin` with zero server) in seconds.

---

## Compatibility Matrix

| Surface / Consumer | Protocol / Interface | Local Entrypoint | Server Required? | Example in This Folder |
| :--- | :--- | :--- | :---: | :--- |
| **Ollama Clients** (Open WebUI, Continue.dev, Aider, Obsidian Copilot, LangChain `ChatOllama`, LlamaIndex) | Ollama REST + NDJSON (`/api/tags`, `/api/show`, `/api/embed`, `/api/generate`, `/api/chat` + `tools`) | `http://127.0.0.1:8787` | Yes (`boresight serve`) | [`01_ollama_compat_client.py`](01_ollama_compat_client.py) |
| **Anthropic SDK & Clients** (Python/TS Anthropic SDK, Claude-compatible tools) | Anthropic Messages API + SSE (`POST /v1/messages`, `tools`/`tool_use`, `POST /v1/messages/count_tokens`) | `ANTHROPIC_BASE_URL=http://127.0.0.1:8787` | Yes (`boresight serve`) | [`02_anthropic_messages_client.py`](02_anthropic_messages_client.py) |
| **OpenAI Clients** (see also [`05_openai_and_rest`](../05_openai_and_rest/README.md)) | OpenAI `/v1/models`, `/v1/chat/completions` (`tools`/`tool_calls`/`role="tool"`), `/v1/embeddings` | `OPENAI_BASE_URL=http://127.0.0.1:8787/v1` | Yes (`boresight serve`) | [`../05_openai_and_rest/`](../05_openai_and_rest/README.md) |
| **Rust Zero-Copy Vectors** | Native `ARAG v1` binary (64B-aligned Int8 + FIPS 180-4 SHA-256) | `data/portable/latest/vectors/asmie_rag_v1.bin` | **No** (zero crates) | [`03_rust_arag_reader/`](03_rust_arag_reader/Cargo.toml) |
| **Pentest Scanner Pipelines** | Nuclei JSONL, Burp Suite XML, SARIF 2.1.0 -> Markdown + JSON dossier | `BoresightKB("data/boresight.db", readonly=True)` | **No** (in-process) | [`04_burp_nuclei_sarif_bridge.py`](04_burp_nuclei_sarif_bridge.py) |
| **`xonoxitron` Ecosystem** (`metamorph`, `bounty-report-studio`, `ebpf-sentinel`) | Prior-art JSON, disclosure draft Markdown, ATT&CK + SigmaHQ YAML | `BoresightKB("data/boresight.db", readonly=True)` | **No** (in-process) | [`05_xonoxitron_ecosystem_bridge.py`](05_xonoxitron_ecosystem_bridge.py) |
| **Docker / Compose & systemd CI** | Hardened non-root container (`65532:65532`), `BORESIGHT_READONLY=1`, loopback `127.0.0.1`, seccomp units | [`deploy/Dockerfile`](../../deploy/Dockerfile) & [`deploy/docker-compose.yml`](../../deploy/docker-compose.yml) | **No** (default audit) | [`06_docker_and_ci_quickstart.sh`](06_docker_and_ci_quickstart.sh) |
| **`v0.3.0` Tool Calling, MCP Resources & Hunt/Enrich APIs** | OpenAI/Anthropic/Ollama `tools`, `/v1/messages/count_tokens`, MCP `resources/*`, `/api/v1/hunt`, `/api/v1/enrich` (5 formats + XXE guard) | `http://127.0.0.1:8787` | Yes (`boresight serve`) | [`07_tool_calling_and_mcp_resources.py`](07_tool_calling_and_mcp_resources.py) |
| **GitHub Action CI Enrichment** | Composite Action (`action.yml`) -> `boresight enrich` offline + Job Summary + SARIF upload | `uses: xonoxitron/boresight@v0.4.0` | **No** (CI runner) | [`github_action_enrich_sarif.yml`](github_action_enrich_sarif.yml) |

---

## Start Boresight Locally (For HTTP Surfaces)

```bash
# Loopback-only, 100% offline (serves Command Deck UI, REST v1, MCP, OpenAI /v1/*, Ollama /api/*, Anthropic /v1/messages)
BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host 127.0.0.1 --port 8787
```

Available local models exposed across Ollama, Anthropic, and OpenAI endpoints:
- **`boresight-analyst:latest`** (or **`boresight-analyst`**): Grounded local offensive-security analyst backed by hybrid Int8 + FTS5 RAG (`15,316` HackerOne reports + `11` lateral feeds + `6,354` CVEs) and prompt-injection fencing (`<untrusted_report_content>`).
- **`qwen2.5-coder:3b-q4_0`** (or **`qwen2.5-coder-3b-instruct`**): Raw bare-metal ASMIE `v0.4.0` Q4_0 decode without automatic RAG injection.
- **`all-minilm-l6-v2:int8`** / **`bge-small-en-v1.5:int8`**: 384-dimensional offline ONNX INT8 embedding models.

---

## 1. Ollama-Compatible Clients (`/api/tags`, `/api/show`, `/api/embed`, `/api/generate`, `/api/chat`)

Verify all Ollama endpoints in one command (zero dependencies beyond `httpx`):

```bash
# Full check (tags, show, 384d embed cosine ranking, generate non-stream + NDJSON stream, grounded chat)
.venv/bin/python examples/10_broad_compatibility/01_ollama_compat_client.py --max-tokens 64

# Fast deterministic check (tags, show, embed + capped short generation)
.venv/bin/python examples/10_broad_compatibility/01_ollama_compat_client.py --fast
```

### Copy-Paste Client Configurations

#### Open WebUI
Point Open WebUI's Ollama backend directly at your local Boresight instance:

```bash
OLLAMA_BASE_URL=http://127.0.0.1:8787 open-webui serve
```

Or in Docker (`--network host` on Linux):

```bash
docker run --rm --network host \
  -e OLLAMA_BASE_URL=http://127.0.0.1:8787 \
  -e ENABLE_OPENAI_API=false \
  ghcr.io/open-webui/open-webui:main
```

#### Continue.dev (`~/.continue/config.yaml`)
```yaml
name: Boresight Local Security Analyst
version: 0.4.0
schema: v1
models:
  - name: Boresight Analyst (Local RAG)
    provider: ollama
    model: boresight-analyst:latest
    apiBase: http://127.0.0.1:8787
  - name: Qwen2.5-Coder 3B (ASMIE Bare-Metal)
    provider: ollama
    model: qwen2.5-coder:3b-q4_0
    apiBase: http://127.0.0.1:8787
  - name: Boresight MiniLM Embeddings (ONNX INT8)
    provider: ollama
    model: all-minilm-l6-v2:int8
    apiBase: http://127.0.0.1:8787
    roles:
      - embed
```

#### Aider
```bash
export OLLAMA_API_BASE="http://127.0.0.1:8787"
aider --model ollama_chat/boresight-analyst:latest
```

#### Obsidian Copilot
In **Obsidian -> Settings -> Copilot -> Custom Models -> Add Model**:
- **Provider**: `Ollama`
- **Base URL**: `http://127.0.0.1:8787`
- **Model Name**: `boresight-analyst:latest`
- **Embedding Model**: `all-minilm-l6-v2:int8`

#### LangChain (`ChatOllama` & `OllamaEmbeddings`)
```python
from langchain_ollama import ChatOllama, OllamaEmbeddings

llm = ChatOllama(
    base_url="http://127.0.0.1:8787",
    model="boresight-analyst:latest",
    temperature=0.15,
    num_predict=160,
)
resp = llm.invoke("Summarize top SSRF metadata bypass vectors backed by HackerOne reports.")
print(resp.content)

emb = OllamaEmbeddings(
    base_url="http://127.0.0.1:8787",
    model="all-minilm-l6-v2:int8",
)
vec = emb.embed_query("OAuth redirect_uri parser differential")
print(f"Embedding dimension: {len(vec)}")  # 384
```

#### LlamaIndex (`Ollama` & `OllamaEmbedding`)
```python
from llama_index.llms.ollama import Ollama
from llama_index.embeddings.ollama import OllamaEmbedding

llm = Ollama(
    base_url="http://127.0.0.1:8787",
    model="boresight-analyst:latest",
    request_timeout=120.0,
)
print(llm.complete("List 3 OWASP CheatSheet defenses for webhook SSRF.").text)

embed_model = OllamaEmbedding(
    base_url="http://127.0.0.1:8787",
    model_name="all-minilm-l6-v2:int8",
)
print(len(embed_model.get_text_embedding("SQL injection ORDER BY allowlist")))  # 384
```

---

## 2. Anthropic Messages API Clients (`POST /v1/messages` & `/v1/messages/count_tokens`)

Verify non-streaming JSON responses and Anthropic SSE streaming (`message_start`, `content_block_start`, `content_block_delta`, `content_block_stop`, `message_delta`, `message_stop`) with `x-api-key` and `anthropic-version` headers:

```bash
.venv/bin/python examples/10_broad_compatibility/02_anthropic_messages_client.py --max-tokens 64
.venv/bin/python examples/10_broad_compatibility/02_anthropic_messages_client.py --fast
```

### Copy-Paste Anthropic SDK Snippets

#### Environment Variables (Works with Python, TypeScript, Go, CLI tools)
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787"
export ANTHROPIC_API_KEY="local-offline"
```

#### Python (`anthropic` SDK)
```python
import anthropic

client = anthropic.Anthropic(
    base_url="http://127.0.0.1:8787",
    api_key="local-offline",
)

msg = client.messages.create(
    model="boresight-analyst",
    max_tokens=160,
    temperature=0.15,
    system="You are an offline AppSec triage engineer. Cite HackerOne #report_id references.",
    messages=[
        {"role": "user", "content": "How can a webhook fetcher prevent SSRF to cloud metadata?"}
    ],
)
print(msg.content[0].text)
```

#### TypeScript / Node.js (`@anthropic-ai/sdk`)
```ts
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic({
  baseURL: "http://127.0.0.1:8787",
  apiKey: "local-offline",
});

const stream = client.messages.stream({
  model: "boresight-analyst",
  max_tokens: 160,
  messages: [{ role: "user", content: "Summarize OAuth redirect_uri bypass patterns." }],
});
for await (const event of stream) {
  if (event.type === "content_block_delta" && event.delta.type === "text_delta") {
    process.stdout.write(event.delta.text);
  }
}
```

---

## 3. Native Rust `ARAG v1` Zero-Crate Vector Reader (`03_rust_arag_reader/`)

Pure Rust stdlib (`0` external crates, `0` network downloads during `cargo build --offline`), implementing:
- 64-byte `ARAG v1` header and 64-byte scope directory parsing (`reports`, `sections`, `techniques`, `cves`)
- 64-byte offset alignment and file-bounds validation across all `74,840` 384d Int8 vectors
- Pure-Rust FIPS 180-4 SHA-256 verification of the trailing 32-byte digest (`d17ff47618314e01...`)
- Auto-vectorized native Rust Int8 dot-product top-K cosine search with exact IEEE-754 parity (`< 1e-6` vs C99, Go, and Node 25)

Build and run into `/tmp/boresight-rust-arag` so zero compiled binaries or `target/` directories pollute the repository:

```bash
cargo run --release --offline \
  --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml \
  --target-dir /tmp/boresight-rust-arag \
  -- --scope reports --query-id 341876 --top-k 8 --iters 50
```

### Cross-Language `ARAG v1` Parity & Latency (`15,316 x 384d`, Anchor `#341876`)

| Runtime | External Deps | Verified Query Latency | Throughput | Max Cosine Delta vs C99 |
| :--- | :---: | ---: | ---: | ---: |
| **Rust 1.96 (`03_rust_arag_reader`, `--release` LTO)** | `0` crates | **`2.04 ms`** (`2,038.8 us`) | **`7.51 M vec/s`** | **`0.000000`** (`< 1e-6`) |
| **ISO C99 (`../07_portable_360_embed/c_arag_vector_search.c`)** | `0` libs (`-lm`) | `3.43 ms` (`3,428.0 us`) | `4.47 M vec/s` | Baseline |
| **Go (`../07_portable_360_embed/go_arag_reader.go`)** | `0` modules | `7.98 ms` (`7,977.2 us`) | `1.92 M vec/s` | `0.000000` (`< 1e-6`) |
| **Node.js 25 (`../07_portable_360_embed/node_sqlite_and_vectors.mjs`)** | `0` npm pkgs | `14.47 ms` | `1.06 M vec/s` | `0.000000` (`< 1e-6`) |

---

## 4. Pentest Scanner Pipeline Bridge (`04_burp_nuclei_sarif_bridge.py`)

Enriches **Nuclei JSONL**, **Burp Suite XML**, and **SARIF 2.1.0** findings 100% offline via `BoresightKB(readonly=True)` with HackerOne precedents, CISA KEV + FIRST EPSS urgency tiers, MITRE ATT&CK / CWE / CAPEC mappings, OWASP CheatSheets remediation, and SigmaHQ detection rules:

```bash
# Run built-in 5-finding demo spanning Nuclei JSONL + Burp XML + SARIF 2.1.0
BORESIGHT_OFFLINE=1 .venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py

# Enrich a real engagement scan export into Markdown + JSON dossiers
BORESIGHT_OFFLINE=1 .venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py \
  --input /path/to/nuclei_or_burp_or_sarif_file \
  --md-out /tmp/engagement_triage.md \
  --json-out /tmp/engagement_triage.json
```

---

## 5. `xonoxitron` Ecosystem Interoperability Bridge (`05_xonoxitron_ecosystem_bridge.py`)

Generates schema-validated offline artifacts backed by `kb.hunt_target()` and empirical corpus CVSS for three sibling repositories from a single `BoresightKB(readonly=True)` handle (validated against [`docs/schemas/*.v1.json`](../../docs/schemas/metamorph.prior-art.v1.json)):
1. **`xonoxitron/metamorph`** -> Prior-art & KEV variant JSON (`metamorph_intel.json`, schema: [`metamorph.prior-art.v1.json`](../../docs/schemas/metamorph.prior-art.v1.json))
2. **`xonoxitron/bounty-report-studio`** -> Structured JSON + Markdown disclosure draft (`bounty_report_draft.{json,md}`, schema: [`bounty-report-studio.draft.v1.json`](../../docs/schemas/bounty-report-studio.draft.v1.json)) with empirical payout quartiles, empirical CVSS, duplicate radar, and OWASP remediation
3. **`xonoxitron/ebpf-sentinel`** -> ATT&CK + SigmaHQ + GTFOBins detection-as-code YAML (`ebpf_sentinel_rules.yaml`, schema: [`ebpf-sentinel.detection-bundle.v1.json`](../../docs/schemas/ebpf-sentinel.detection-bundle.v1.json)) with Linux eBPF sensor watchpoints

```bash
# Print all three ecosystem bundles to stdout (zero files created)
BORESIGHT_OFFLINE=1 .venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py

# Write all three bundles to an export directory for a specific scenario & program
BORESIGHT_OFFLINE=1 .venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py \
  --program Shopify --vuln-class SSRF --tech "apache 2.4.49" "grafana 8.3.0" \
  --scenario "SSRF in webhook preview renderer reaching internal cloud metadata endpoint" \
  --out-dir /tmp/boresight-ecosystem-export
```

---

## 6. Hardened Docker, Compose, systemd & Headless CI Quickstart (`06_docker_and_ci_quickstart.sh`)

Validates all container and systemd hardening invariants (`deploy/Dockerfile`, `deploy/docker-compose.yml`, `deploy/boresight.service`, `deploy/boresight-refresh.{service,timer}`) and runs an offline CLI + SDK smoke check:

```bash
# Default fast offline validation (32 checks, skips docker build)
./examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh

# Optionally execute a local multi-stage Docker build as well
./examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh --build-docker

# Run the hardened offline Docker Compose stack directly (defaults to BORESIGHT_READONLY=1)
docker compose -f deploy/docker-compose.yml up --build
```

---

## 7. `v0.3.0` Native Tool Calling, MCP Resources & Hunt/Enrich APIs (`07_tool_calling_and_mcp_resources.py`)

End-to-end live verifier covering all new `v0.3.0` protocol parity and operator workflow surfaces against a running Boresight server:
1. **OpenAI `POST /v1/chat/completions`**: `tools` / `tool_choice` / `tool_calls` (`finish_reason: "tool_calls"`) + `role: "tool"` multi-turn follow-up
2. **Anthropic `POST /v1/messages` + `POST /v1/messages/count_tokens`**: token counting + `tools` / `tool_use` content blocks
3. **Ollama `POST /api/chat` + `/api/show`**: `"tools"` capability + `message.tool_calls`
4. **MCP Resources (`POST /api/mcp`)**: `resources` capability, 16 tools (`+boresight_hunt_target`, `+boresight_enrich_findings`), `resources/list`, `resources/templates/list`, and `resources/read` (`boresight://stats`, `boresight://report/341876`, `boresight://cve/CVE-2021-41773`)
5. **`POST /api/v1/hunt`**: 1-command Target Attack Dossier with HMAC-SHA256 receipt
6. **`POST /api/v1/enrich`**: Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, and CycloneDX JSON SBOM enrichment + strict XXE DTD/ENTITY HTTP `400` rejection

```bash
# Full verification including live ASMIE tool calling across OpenAI, Anthropic & Ollama
.venv/bin/python examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py --fast

# Embedder-only verification (MCP resources, /api/v1/hunt, /api/v1/enrich + XXE guard)
.venv/bin/python examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py --skip-llm
```

---

## 8. Reusable GitHub Action Workflow (`github_action_enrich_sarif.yml`)

Copy [`github_action_enrich_sarif.yml`](github_action_enrich_sarif.yml) into `.github/workflows/` to run Boresight's root [`action.yml`](../../action.yml) composite action on Nuclei scans or CycloneDX SBOMs, append the Markdown dossier to `$GITHUB_STEP_SUMMARY`, upload enriched SARIF 2.1.0 to GitHub Code Scanning, and fail builds (`exit 2`) on active CISA KEV matches.
