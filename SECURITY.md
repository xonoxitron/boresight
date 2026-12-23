# Security Policy

**Boresight** ingests untrusted publicly disclosed vulnerability reports, exploit write-ups,
Nuclei YAML checks, and community security feeds, executes local LLM inference through native
assembly (**ASMIE v0.4.0**), and exposes local HTTP/REST, OpenAI-compatible (`/v1/*`), and
Stdio/HTTP MCP interfaces. We treat offline isolation, prompt-injection containment, XSS
prevention, cryptographic receipt integrity, and secret hygiene as first-class requirements.

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `0.2.x` / `main` | Yes | Active flagship release; full CI & Security Gate |
| `0.1.x` | Security fixes | Initial release; upgrade to `0.2.x` |

---

## Threat Model & Built-In Countermeasures

### 1. Strict Offline Runtime & Zero-Egress Boundary (`BORESIGHT_OFFLINE=1`)
- **Offline by Default**: `boresight serve`, `boresight mcp-stdio`, `BoresightKB`, and the
  Radial Atlas web UI run with `BORESIGHT_OFFLINE=1` by default and make **zero** outbound
  network calls.
- **Self-Hosted Frontend Assets**: Typography (`Recursive` variable WOFF2) and local program
  logos are served strictly from local disk: zero Google Fonts, external CDNs, or telemetry
  beacons. Both CI (`.github/workflows/security.yml`) and `scripts/check_repo.py` enforce this
  invariant automatically.
- **Explicit Sync Separation**: Network fetches are confined strictly to explicit operator
  commands under `scripts/boresight_ingest.py` / `scripts/sync_corpus.sh`.

### 2. Loopback Default, Origin Enforcement & Optional Bearer Auth
- **Loopback Binding**: `boresight serve` binds strictly to `127.0.0.1:8787` by default.
  Exposing the server beyond loopback requires an explicit `--host` override and should be
  paired with `BORESIGHT_API_TOKEN` and TLS termination.
- **Streamable HTTP MCP Guards (`backend/boresight/api/mcp.py`)**:
  - Enforces strict `Origin` allow-listing to block DNS-rebinding and cross-origin browser
    requests (`403` / JSON-RPC `-32000`).
  - Rejects non-`POST` methods (`405`), caps JSON-RPC batch size, exposes strictly read-only
    corpus tools, and rejects unknown tool names (`-32602`).
- **Stdio MCP Transport**: `boresight mcp-stdio --readonly` opens SQLite in read-only mode
  with zero listening TCP sockets.

### 3. Prompt-Injection Fencing & Browser XSS Defenses
- **Untrusted Corpus Fencing (`backend/boresight/engine/asmie_runtime.py`, `agent.py`)**:
  - Third-party HackerOne write-ups, lateral feed entries, and Nuclei templates are wrapped
    inside explicit `<untrusted_report_content>` delimiters before entering ASMIE prompts.
  - ChatML control tokens (`<|im_start|>`, `<|im_end|>`, `<|...|>`) embedded inside untrusted
    reports are neutralized prior to tokenization so malicious disclosures cannot hijack role
    boundaries.
  - Triage and structured tool-selection steps use ASMIE's zero-malloc RFC 8259 JSON and
    closed-set ENUM grammar FSMs.
- **Safe Frontend Rendering (`frontend/`)**:
  - Report write-ups render through `react-markdown` with raw HTML execution disabled.
  - External Markdown `<img>` tags are neutralized into clickable outbound links to prevent
    blind IP-tracking / SSRF-style beacon callbacks from malicious write-ups.

### 4. Cryptographic Integrity, Hash-Chained HMAC Receipts & Key Hygiene
- **Model & Pack Attestation**: `boresight doctor` verifies SHA-256 digests of provisioned
  GGUF and ONNX INT8 models (`KNOWN_MODEL_SHA256`), `boresight pack verify` validates all
  pack file SHA-256 checksums, SQLite `PRAGMA integrity_check`, all 6 FTS5 tables, and the
  trailing 32-byte SHA-256 of `vectors/asmie_rag_v1.bin` (`ARAG v1`). Optional `.asml` LoRA
  adapters support SHA-256 pinning (`--lora-sha256`).
- **Hash-Chained `HMAC-SHA256` Receipts (`backend/boresight/engine/receipts.py`)**: Every tool
  invocation and local analyst session records a chained `HMAC-SHA256` receipt verifiable via
  `GET /api/v1/agent/sessions/{sid}`.
- **`data/.receipt_key` Secret Hygiene**:
  - The 32-byte local HMAC key (`data/.receipt_key`, mode `0600`) is machine-local runtime
    state and **MUST NEVER** be committed to git, embedded in Docker images, or bundled into
    shared Portable Knowledge Packs (`boresight pack export` excludes `.receipt_key` and
    private `custom_docs` by default).
  - `.gitignore` and `scripts/check_repo.py` enforce zero tracked keys or credentials.

### 5. Underlying Native Inference Engine (`asmie/`)
- Memory-safety, ELF CET/BTI hardware CFI, `FULL RELRO`, `GNU_STACK RW`, parser fuzzing,
  and Linux `seccomp-bpf` / Landlock sandboxing for `libasmie.so` are audited continuously in
  [`xonoxitron/asmie/SECURITY.md`](https://github.com/xonoxitron/asmie/blob/main/SECURITY.md).

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities** (including
prompt-injection/ChatML escapes, XSS in Markdown rendering, MCP origin-check bypasses, SQL
injection, arbitrary file read/path traversal during pack import or ingest, or credential
leakage).

Instead, report vulnerabilities privately via:

1. **GitHub Private Vulnerability Reporting** *(preferred)*:
   **[https://github.com/xonoxitron/boresight/security/advisories/new](https://github.com/xonoxitron/boresight/security/advisories/new)**
2. **Direct Maintainer Contact**: If Private Vulnerability Reporting is unavailable on a fork
   or mirror, contact `@xonoxitron` privately via GitHub.

### What to Include

- Affected component (e.g., `backend/boresight/api/mcp.py`, `backend/boresight/pipeline/pack_exporter.py`,
  `frontend/src/pages/ReportPage.tsx`)
- Version or commit hash (`boresight --version` / `git rev-parse --short HEAD`)
- Minimal reproduction steps or PoC payload
- Impact assessment and suggested remediation (optional)

### Response Timeline

- **Acknowledgment**: Within 48 hours
- **Triage & Root Cause**: Within 5 business days
- **Coordinated Fix & Advisory**: Regression tests added under `tests/` and
  `.github/workflows/security.yml` prior to public disclosure.

### Out of Scope

- Vulnerabilities inside third-party products documented in the publicly disclosed HackerOne
  or CVE corpora (report those to the affected vendor or CNA).
- Native C99/assembly bugs inside upstream `asmie/` (report directly to
  [`xonoxitron/asmie`](https://github.com/xonoxitron/asmie/security/advisories/new)).
