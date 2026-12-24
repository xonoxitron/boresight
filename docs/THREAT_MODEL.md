# Boresight Threat Model & Production Hardening (`v0.5.0`)

This document defines the trust boundaries, STRIDE threat analysis, concrete security controls, cryptographic key lifecycle, and reverse-proxy deployment guidance for running **Boresight** in single-operator, shared-team, and air-gapped environments.

---

## 1. Architecture & Trust Boundaries

```mermaid
flowchart LR
    subgraph UNTRUSTED["Untrusted Inputs (Offline Ingestion & Client Uploads)"]
        H1["Public H1 Disclosures & Lateral Feeds"]
        SCAN["Scanner / SBOM Uploads (Nuclei, Burp XML, SARIF, Nmap, CDX)"]
        PACK["Portable Knowledge Pack (.tar.gz / .zip)"]
    end

    subgraph BOUNDARY["Boresight Runtime Process (BORESIGHT_OFFLINE=1, UID 65532)"]
        MW["Pure ASGI Middleware\nCSP / CORS / Scoped Auth / Streaming Body Caps / Rate Limit"]
        API["REST v1 · MCP · OpenAI · Ollama · Anthropic"]
        DEF["defusedxml XXE Guard + Zip/Tar-Slip Validator"]
        FENCE["Nonce Prompt-Injection Fence + Bidi/ChatML Scrubber"]
        DB["SQLite WAL (:ro Corpus + Optional :rw State DB)\n6x FTS5 + C99 SIMD Int8"]
        ASMIE["ASMIE v0.4.0 (libasmie)\nCTX_FLAG_ZEROIZE_ON_FREE + seccomp/Landlock"]
        HMAC["Chained HMAC-SHA256 Receipts (.receipt_keys.json)"]
    end

    H1 -->|Offline ingest only| DB
    SCAN -->|10 MiB cap + defusedxml| DEF --> API
    PACK -->|SHA-256 + slip guard| DEF --> DB
    MW --> API --> DB
    API --> FENCE --> ASMIE
    API --> HMAC
```

### Core Trust Invariants
1. **Zero Runtime Egress**: `boresight serve`, `boresight mcp-stdio`, `BoresightKB`, and `frontend/dist/` make **zero** outbound network connections.
2. **Untrusted Corpus Assumption**: Every publicly disclosed HackerOne write-up, lateral feed entry, and scanner description is treated as attacker-controlled text that may contain prompt injections, ChatML control tokens, bidi spoofing, XSS payloads, or XXE entities.
3. **Immutable Corpus / Isolated State**: Production containers mount `/data/boresight.db` read-only (`:ro`) with `BORESIGHT_READONLY=1`, optionally routing mutable operational tables (`tool_receipts`, `agent_sessions`, `engagements`) to a separate `BORESIGHT_STATE_DB`.

---

## 2. STRIDE Analysis & Implemented Mitigations

| Category | Concrete Threat | Boresight Mitigation & Code Boundary |
| :--- | :--- | :--- |
| **Spoofing** | Cross-origin browser DNS rebinding to `127.0.0.1:8787/api/mcp`; weak token comparisons or non-ASCII auth crash. | Strict scheme+host `Origin` allow-list (`403` / `-32000`) independent of `Host` header (`backend/boresight/api/mcp.py`). UTF-8 byte-safe `hmac.compare_digest` in `_BearerAuthMiddleware` (`backend/boresight/main.py`) with normalized paths and scoped tokens (`BORESIGHT_API_TOKENS`). |
| **Tampering** | Prompt injection in H1 write-ups hijacking LLM tool calls or exfiltrating private `custom_docs`; tampered `.asml` LoRA or Portable Packs; altered tool receipts. | Per-request nonce-delimited `<untrusted_data nonce="...">` fencing, case-insensitive tag neutralization, invisible Unicode bidi stripping, ChatML token neutralization, caller `tools` separated from `role="system"`, opt-in `allow_private_docs` in ReAct (`backend/boresight/engine/agent.py`), SHA-256 verification for models/LoRA/packs, and chained `HMAC-SHA256` receipts (`backend/boresight/engine/receipts.py`). |
| **Repudiation** | Disputed agent actions or silent modifications to local analysis history. | Every tool call, hunt, enrich, and agent turn writes a chained `HMAC-SHA256` receipt binding canonical JSON fields (`receipt_id`, `session_id`, `caller`, `tool_name`, `args_sha256`, `result_sha256`, `prev_receipt_hmac`, `created_at`), auditable via `GET /api/v1/receipts/verify`. |
| **Information Disclosure** | Blind tracking pixels (`<img>`) in write-ups leaking analyst IPs; `/api/docs` CDN leaks; unauthenticated `/openapi.json` or `/api/v1/system/health` host-path leaks; KV-cache remnants in RAM. | Strict `_OFFLINE_CSP` (`default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`), self-hosted offline `/api/docs`, remote Markdown `<img>` rewritten to safe text links, `/api/openapi.json` and `/api/v1/system/health` gated behind auth (minimal `/healthz` + `/readyz` leak zero paths), and `ASMIE_CTX_FLAG_ZEROIZE_ON_FREE` wiping KV buffers on free. |
| **Denial of Service** | Unbounded chunked POST bodies; XML Billion Laughs / XXE in `/enrich`; ReDoS in `parse_tech()`; blocking asyncio event loop; abandoned SSE generations exhausting LLM slots. | Pure ASGI streaming `_BodyLimitMiddleware` (`64 KiB` MCP, `10 MiB` enrich, `1 MiB` API), `defusedxml` (`forbid_dtd/entities/external`), 100-char ReDoS guard on `parse_tech()`, bounded read `ThreadPoolExecutor`, FIFO ASMIE context pool with `max_waiters` -> `503`, `<100 ms` SSE disconnect `cancel_event`, optional `BORESIGHT_RATE_LIMIT_RPM`, `pids_limit: 128`, and `TasksMax=256`. |
| **Elevation of Privilege** | Zip-slip/tar-slip/symlink escape during `boresight pack import`; `source_path` traversal on `/api/v1/docs`; container root escape; native C faults. | Strict path canonicalization & symlink rejection in `pack_exporter.py` and `v1.py`; non-root UID/GID `65532`, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges`, `IPAddressDeny=any` (systemd), zero-egress K8s `NetworkPolicy`, and opt-in `BORESIGHT_ASMIE_SANDBOX=1` (`seccomp-bpf` / Landlock). |

---

## 3. Cryptographic Key Hygiene & `.receipt_key` Rotation

Boresight signs tool and session audit chains using 32-byte machine-local HMAC keys created atomically (`O_CREAT | O_EXCL`, mode `0600`).

### Key Handling Rules
- **Never commit or distribute** `data/.receipt_key` or `data/.receipt_keys.json`. `boresight pack export` always excludes key material and private notes by default.
- In `readonly=True` mode without an existing key, receipts return explicit `persisted=False, signed=False` rather than signing with an unverifiable ephemeral RAM key.

### Zero-Downtime Key Rotation
Boresight's receipt engine supports multi-key rotation via `.receipt_keys.json` (`kid` keyring):

1. Rotate the active key using `ReceiptLedger.rotate_key()` (or provision a new `kid` entry while keeping historical `kid` keys readable for verification).
2. New receipts sign with the newly active `kid`; `GET /api/v1/receipts/verify` validates older segments against their recorded `kid` and reports `{ok, checked, broken_ids, key_ids}`.
3. Archive and shred retired keys only after the retention window for historical sessions has elapsed.

---

## 4. Scoped API Token Rotation (`BORESIGHT_API_TOKENS`)

When deploying beyond loopback, avoid a single static admin token. Configure scoped tokens with overlapping validity during rotation:

```bash
# Example: read-only IDE/MCP token + analyst LLM token + admin rotation overlap
export BORESIGHT_API_TOKENS='[
  {"id": "ide-ro-2026q1", "token": "<32-byte-random>", "scopes": ["read"]},
  {"id": "analyst-llm",   "token": "<32-byte-random>", "scopes": ["read", "llm", "write"]},
  {"id": "ops-admin-v2",  "token": "<32-byte-random>", "scopes": ["admin"]}
]'
```

Rotate by appending the new token, rolling clients over, and removing the superseded entry on reload.

---

## 5. TLS Reverse-Proxy Hardening (Shared LAN / Team Deployments)

Keep Boresight bound strictly to `127.0.0.1:8787` and terminate TLS 1.3 in front with Caddy or nginx:

```nginx
server {
    listen 443 ssl http2;
    server_name boresight.internal.example;

    ssl_protocols TLSv1.3;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    # Match Boresight's 10 MiB /api/v1/enrich ceiling
    client_max_body_size 11m;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        # Required for SSE streaming (/api/v1/ask, /agent/run, /v1/messages, /v1/chat/completions)
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
}
```

Set `BORESIGHT_ALLOWED_ORIGINS="https://boresight.internal.example"` so Streamable HTTP MCP accepts requests exclusively from your internal origin while continuing to reject arbitrary origins with `403`.

For private vulnerability reporting, see [`../SECURITY.md`](../SECURITY.md).
