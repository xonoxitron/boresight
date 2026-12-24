# 01: Quickstart & Bootstrap (Zero to Running in 5 Minutes)

Get **Boresight** verified and running **100% offline** in under five minutes. Everything in this directory runs locally against `data/boresight.db`, ASMIE `v0.4.0` (`libasmie.{so,dylib,dll}`), and local ONNX/GGUF weights with **zero cloud APIs and zero outbound HTTP traffic**.

---

## Verified Local Runtime Layout

Before running, Boresight expects the workspace layout below (checked automatically by `bootstrap.sh`):

| Component | Default Path | Purpose |
|---|---|---|
| Python 3.12 Runtime & CLI | `.venv/bin/python`, `.venv/bin/boresight` | Editable Boresight package, SDK, CLI, FastAPI & MCP servers |
| ASMIE v0.4.0 Bare-Metal Engine | `asmie/build/libasmie.{so,dylib,dll}` | ISO C99 + AVX2/NEON/RVV LLM engine (KV INT8, ASPX prefix cache, LoRA) |
| Local LLM Weights & Tokenizer | `data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf` | Local analyst, ReAct planner & RFC 8259 JSON triage model |
| Offline ONNX INT8 Embedder | `data/models/embedders/all-MiniLM-L6-v2/` | 384-dim sentence embeddings (`model_int8.onnx` + `tokenizer.json`) |
| Single-File Knowledge Base | `data/boresight.db` | 15,316 H1 reports, 43,082 passages, 10,088 lateral entries (11 sources), 6,354 CVEs, 74,840 Int8 vectors |
| Portable Knowledge Pack | `data/portable/latest/` | 23/23 SHA-256 verified export + zero-copy `ARAG v1` binary vectors |
| Offline Web SPA | `frontend/dist/` | Self-hosted Radial Atlas & Analyst Workbench (0 CDN URLs, local WOFF2 fonts) |

---

## Files in This Folder

| File | What It Does |
|---|---|
| [`bootstrap.sh`](bootstrap.sh) | One-command environment sanity check, `boresight doctor`, quick hybrid search smoke test, quickstart cheat sheet, and optional `--serve` launcher |
| [`verify_offline.sh`](verify_offline.sh) | Proves 100% air-gapped offline operation (`BORESIGHT_OFFLINE=1`, 0 CDN URLs in `frontend/dist`, `boresight doctor`, offline search, and `boresight pack verify`) |
| [`quickstart.py`](quickstart.py) | 60-second single-file Python SDK tour: corpus stats, hybrid RRF search, H1 report inspection, program history + attack surface, CVE/KEV/EPSS check, lateral ATT&CK/OWASP/Sigma lookup, and optional `--with-llm` local ASMIE synthesis |

---

## 5-Minute Walkthrough

Run all commands from the repository root (`/path/to/boresight`):

### Step 1: Bootstrap & Health Check (~5 seconds)

```bash
./examples/01_quickstart_bootstrap/bootstrap.sh
```

Want full SHA-256 verification of the 1.86 GiB GGUF weights and ONNX model too?

```bash
./examples/01_quickstart_bootstrap/bootstrap.sh --full-check
```

### Step 2: Prove 100% Offline & Air-Gapped Integrity (~10 seconds)

```bash
./examples/01_quickstart_bootstrap/verify_offline.sh
```

### Step 3: Run the 60-Second Python SDK Showcase (~3 seconds)

```bash
.venv/bin/python examples/01_quickstart_bootstrap/quickstart.py
```

Include live local bare-metal **ASMIE v0.4.0** grounded synthesis with inline `#report_id` citations and HMAC-SHA256 receipt:

```bash
.venv/bin/python examples/01_quickstart_bootstrap/quickstart.py --with-llm
```

Customize the target program or report ID:

```bash
.venv/bin/python examples/01_quickstart_bootstrap/quickstart.py --program GitLab --report-id 767770
```

### Step 4: Launch the Offline Web UI & Radial Atlas

```bash
./examples/01_quickstart_bootstrap/bootstrap.sh --serve
# Or directly:
BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host 127.0.0.1 --port 8787
```

Then open **`http://127.0.0.1:8787`** in your browser.

---

## Next Steps

- **In-Process Python SDK Recipes**: Explore [`../02_python_sdk/README.md`](../02_python_sdk/README.md) for 8 focused zero-server scripts (recon, RRF tuning, duplicate/bypass chains, defense bypasses, CVE audits, purple-team briefs, isolated private notes, and CI/CD SARIF gates).
- **Composable CLI & Shell Workflows**: Explore [`../03_cli_workflows/README.md`](../03_cli_workflows/README.md) for target hunt dossiers, purple-team Markdown briefs, `jq`/JSONL pipelines, and air-gapped pack sync workflows.
