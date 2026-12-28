# Security Policy

**Boresight** (`v0.7.0`) ingests untrusted publicly disclosed vulnerability reports, exploit
write-ups, Nuclei YAML checks, scanner/SBOM inputs, and community security feeds, executes
local LLM inference through native assembly (**ASMIE v0.5.0**), and exposes local HTTP/REST,
OpenAI (`/v1/*`), Ollama (`/api/*`), Anthropic (`/v1/messages`), and dual Stdio/HTTP MCP
interfaces. We treat strict offline isolation, prompt-injection containment, XSS/XXE
prevention, archive extraction safety, cryptographic receipt integrity, and secret hygiene
as non-negotiable engineering invariants.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the formal STRIDE threat model,
trust-boundary diagram, `.receipt_key` rotation guide, and reverse-proxy TLS checklist.

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `0.7.x` / `main` | Yes | Active flagship release (`0.7.0`); native ASMIE v0.5.0 acceleration, P0 real-SARIF CI gate fidelity, 20-tool MCP (`--profile core\|full`), opt-in delta overlay sync, Bandit SARIF, 30-vector red-team & mandatory `axe-core` WCAG AA |
| `0.6.x` | Security fixes | Previous release; upgrade to `0.7.x` |
| `0.5.x` | No | End of life; upgrade to `0.7.x` |
| `0.4.x` | No | End of life; upgrade to `0.7.x` |
| `0.3.x` | No | End of life; upgrade to `0.7.x` |
| `0.2.x` | No | End of life; upgrade to `0.7.x` |
| `0.1.x` | No | End of life; upgrade to `0.7.x` |

---

## Threat Model & Built-In Countermeasures

### 1. Strict Offline Runtime & Zero-Egress Boundary (`BORESIGHT_OFFLINE=1`)
- **Offline by Default**: `boresight serve [--readonly]`, `boresight mcp-stdio`, `BoresightKB`,
  CLI workflows (`hunt`, `enrich`, `search`, `ask`, `triage`, `doctor`, `pack`), and the
  5-Lens Command Deck SPA run with `BORESIGHT_OFFLINE=1` by default and open **zero** outbound
  network sockets.
- **Self-Hosted Frontend & Zero-CDN `/api/docs`**: Typography (`Recursive` variable WOFF2),
  program logos, and OpenAPI documentation are served strictly from local disk: zero Google
  Fonts, unpkg, jsDelivr, or external telemetry beacons. Pure ASGI `_SecurityHeadersMiddleware`
  emits strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  and `Permissions-Policy`.
- **Explicit Setup & Sync Separation**: Network calls are confined strictly to explicit
  operator commands (`boresight models pull`, `boresight init`, `scripts/boresight_ingest.py`,
  `scripts/sync_corpus.sh`). `boresight models pull` enforces HTTPS redirect host allowlisting,
  mid-stream byte-size caps, atomic `.part` swap, and strict SHA-256 verification.
- **Container & systemd Zero-Egress Enforcement**: `deploy/Dockerfile` omits online sync
  scripts and locks `/app` read-only (`root:root`, `0555`/`0444`), `deploy/docker-compose.yml`
  uses an `internal: true` bridge with `/data:ro` and `pids_limit: 128`, `deploy/boresight.service`
  enforces `IPAddressDeny=any` / `IPAddressAllow=localhost` / `TasksMax=256`, and
  `deploy/k8s-deployment.yaml` ships a zero-egress `NetworkPolicy` (`egress: []`).

### 2. Loopback Default, Scoped Auth, Streaming Body Caps & MCP Guards
- **Loopback Binding & Scoped Tokens**: `boresight serve` binds strictly to `127.0.0.1:8787`
  by default. Exposing beyond loopback requires `--host`, TLS termination, and
  `BORESIGHT_API_TOKEN` or scoped multi-token `BORESIGHT_API_TOKENS` (`read`, `write`, `llm`,
  `admin` with zero-downtime overlap), using UTF-8 constant-time `hmac.compare_digest`
  comparison, normalized paths, `WWW-Authenticate: Bearer`, and RFC 9728 metadata.
  Unauthenticated probes are restricted to minimal `/healthz` and `/readyz` (zero host paths).
- **Streaming Body Caps & Rate Limiting**: Pure ASGI body-limit middleware enforces caps on
  both `Content-Length` and chunked streams before buffering (`64 KiB` on `/api/mcp`, `10 MiB`
  on `/api/v1/enrich*`, `1 MiB` on all other POST/PUT API routes), alongside configurable
  `BORESIGHT_RATE_LIMIT_RPM` token-bucket limiting.
- **Streamable HTTP MCP Guards (`backend/boresight/api/mcp.py`)**:
  - Strict scheme + host `Origin` allow-listing (`403` / JSON-RPC `-32000`) independent of
    client-spoofed `Host` headers.
  - `64 KiB` body cap (`413`), max `10` messages per JSON-RPC batch (`400`), `Mcp-Session-Id`
    lifecycle (`DELETE /api/mcp` teardown), and unknown tool rejection (`-32602`).
- **Stdio MCP Transport**: `boresight mcp-stdio --readonly` opens SQLite in read-only mode
  with zero listening TCP sockets.

### 3. Prompt-Injection Fencing, XXE / Archive / Path Traversal & XSS Defenses
- **Untrusted Corpus Fencing (`backend/boresight/engine/agent.py`, `asmie_runtime.py`)**:
  - Third-party write-ups, lateral feed entries, ReAct prior turns, triage fields, and tool
    results are sanitized of ChatML control tokens (`<|im_start|>`, `<|im_end|>`,
    `<|endoftext|>`), stripped of invisible Unicode bidi/zero-width characters, and wrapped
    inside per-request nonce-delimited untrusted-data tags across all 7 LLM surfaces.
  - Caller-supplied tool schemas are isolated from system instructions, private `custom_docs`
    require explicit opt-in inside autonomous ReAct loops, and citations are verified against
    the retrieved evidence set.
- **XXE, Zip-Slip / Tar-Slip & Path Traversal Protections**:
  - `/api/v1/enrich` and `boresight enrich` parse XML strictly through `defusedxml`
    (`forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`), rejecting XML
    `<!DOCTYPE` / `<!ENTITY` payloads with HTTP `400` and oversized uploads (`> 10 MiB`)
    with HTTP `413`.
  - `boresight pack import` rejects zip-slip, tar-slip (`..`), absolute member paths, and
    symlink/hardlink archive escapes.
  - `/api/v1/docs` rejects `source_path` traversal with HTTP `400`.
- **Safe Frontend Rendering (`frontend/`)**:
  - Report write-ups render through `react-markdown` with raw HTML execution disabled,
    `javascript:` URIs stripped, and external `<img>` tags neutralized into clickable outbound
    links (`rel="noopener noreferrer nofollow"`) to prevent blind tracking callbacks.

### 4. Cryptographic Integrity, Hash-Chained HMAC Receipts & Native Sandboxing
- **Model, LoRA & Pack Attestation**: `boresight doctor` and `boresight models verify` check
  SHA-256 digests (`KNOWN_MODEL_SHA256`), `boresight pack verify` validates all `532/532` pack
  SHA-256 digests, SQLite `PRAGMA integrity_check`, all 6 FTS5 tables, and the trailing
  32-byte SHA-256 of `vectors/asmie_rag_v1.bin` (`ARAG v1`). `.asml` LoRA adapters support
  strict SHA-256 pinning (`--lora-sha256` / `BORESIGHT_LORA_SHA256`).
- **Hash-Chained `HMAC-SHA256` Receipts (`backend/boresight/engine/receipts.py`)**: Every tool
  and session records a chained `HMAC-SHA256` receipt verifiable via `GET /api/v1/receipts/verify`
  and `GET /api/v1/agent/sessions/{sid}`. Supports key rotation via `.receipt_keys.json`.
- **`data/.receipt_key` Secret Hygiene**:
  - Created atomically (`O_CREAT | O_EXCL`, mode `0600`) and strictly excluded from git,
    Docker images, and Portable Knowledge Packs (`exclude_private=True`).
  - `.gitignore`, `scripts/check_repo.py`, and `.github/workflows/security.yml` enforce zero
    tracked keys, credentials, or personal paths.
- **Underlying Native Inference Engine (`asmie/`)**:
  - Boresight enables `ASMIE_CTX_FLAG_ZEROIZE_ON_FREE` and opt-in Linux `seccomp-bpf` /
    Landlock sandboxing (`BORESIGHT_ASMIE_SANDBOX=1`).
  - Native C99/assembly memory-safety, ELF CET/BTI CFI, `FULL RELRO`, and fuzzing are audited
    in [`xonoxitron/asmie/SECURITY.md`](https://github.com/xonoxitron/asmie/blob/main/SECURITY.md).

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities** (including
prompt-injection/ChatML escapes, XSS in Markdown rendering, XXE, zip-slip/tar-slip, MCP
origin-check bypasses, auth bypasses, SQL injection, path traversal, or credential leakage).

Instead, report vulnerabilities privately via:

1. **GitHub Private Vulnerability Reporting** *(preferred)*:
   **[https://github.com/xonoxitron/boresight/security/advisories/new](https://github.com/xonoxitron/boresight/security/advisories/new)**
2. **Direct Maintainer Contact**: If Private Vulnerability Reporting is unavailable on a fork
   or mirror, contact `@xonoxitron` privately via GitHub.

### What to Include

- Affected component (e.g., `backend/boresight/api/mcp.py`, `backend/boresight/core/workflows.py`,
  `backend/boresight/pipeline/pack_exporter.py`, `frontend/src/components/Writeup.tsx`)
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
