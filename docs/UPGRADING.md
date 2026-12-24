# Upgrading Boresight (`v0.3.x / v0.4.0` -> `v0.5.0`)

This guide covers breaking or operational changes when upgrading from Boresight `v0.3.x` or `v0.4.0` to `v0.5.0`, split read-only corpus + writable state DB setups, fail-closed `BORESIGHT_API_TOKENS` validation, Receipt Ledger v3, native Windows vs WSL2 guidance, and hardened container/systemd/Kubernetes updates.

---

## 1. Quick Upgrade Path (Existing Local Checkout)

```bash
git pull origin main
git submodule update --init --recursive

# Rebuild ASMIE v0.4.0, native C99 AVX2/NEON Int8 SIMD kernel, and offline SPA
make setup && make asmie && make native && make frontend

# Verify runtime, schema indexes, ONNX embedder, SQLite WAL, and 6x FTS5 offline
BORESIGHT_OFFLINE=1 .venv/bin/boresight doctor --fast --json
```

---

## 2. SQLite Performance Indexes (`5 -> 52`) & Split State DB (`BORESIGHT_STATE_DB`)

### Schema Indexes & Non-Thrashing Cache Stamps
- `v0.5.0` maintains all `52` canonical SQLite performance indexes (covering `reports`, `sections`, `techniques`, `cves`, `cve_map`, `entity_links`, `report_refs`, `report_tags`, `tool_receipts`, `agent_sessions`, `engagements`, and `custom_docs`) and adds `result_summary_sha256` & `seq_no` columns to `tool_receipts` for Receipt Ledger v3 (`hmac-sha256-v3`, backwards-compatible with legacy `v1`/`v2` chains).
- On writable databases, missing canonical indexes and Receipt v3 columns are migrated automatically on startup (`BoresightKB` / `boresight serve`). For read-only deployments (`BORESIGHT_READONLY=1`), apply migrations once on your staging host or re-export a fresh `v0.5.0` Portable Knowledge Pack (`boresight pack export data/portable`).
- `data_version()` and `corpus_version()` now key strictly on monotonic `meta` timestamps (`data_at`, `custom_docs_at`, `embeddings_at`) so operational writes (`tool_receipts`, `agent_sessions`, `engagements`) never invalidate corpus/vector/graph caches (`0.014 ms`).

### Recommended Split `:ro` Corpus + Writable State Overlay
Keep your large `295 MiB` corpus immutable (`:ro`) while persisting receipts, agent sessions, and engagements in a separate writable SQLite file:

```bash
export BORESIGHT_OFFLINE=1
export BORESIGHT_READONLY=1
export BORESIGHT_DB="/data/boresight.db"
export BORESIGHT_STATE_DB="/state/boresight-state.db"
export BORESIGHT_WORK_DIR="/state/work"
boresight serve --host 127.0.0.1 --port 8787 --readonly
```

- **Docker Compose**: use the built-in `overlay` profile (`docker compose -f deploy/docker-compose.yml --profile overlay up --build boresight-overlay`), which mounts `/data:ro` alongside a named `boresight_state` volume at `/state:rw`.
- **Docker / Kubernetes Scratch Space**: `deploy/docker-compose.yml` now provisions `/tmp:size=512m` and `deploy/k8s-deployment.yaml` uses a disk-backed `512Mi` `emptyDir` with `BORESIGHT_WORK_DIR=/tmp/boresight` so `verify-pack` and state operations never hit `64 MiB` `ENOSPC`.
- **Backup & Restore**: back up operational state with `boresight backup --out state-backup.tar.gz` and restore cleanly with `boresight restore state-backup.tar.gz`.

---

## 3. Fail-Closed `BORESIGHT_API_TOKENS` & RFC 6750 Status Codes

In `v0.5.0`, `BORESIGHT_API_TOKENS` parsing is strictly **fail-closed**:

- If `BORESIGHT_API_TOKENS` looks like a filesystem path (starts with `/`, `./`, `../`, `~`, or ends with `.json`) and the file is missing or unreadable, startup fails immediately with exit code `1` instead of treating the path string as a token.
- If `BORESIGHT_API_TOKENS` starts with `[` or `{` and contains malformed JSON, startup fails closed with exit code `1`.
- Valid scopes are `read`, `write`, `private`, `llm`, `metrics`, `admin` (plus `*` or `all` expanding to all scopes).
- Missing, invalid, or expired Bearer / `x-api-key` tokens return RFC 6750 **HTTP `401 Unauthorized`** (`WWW-Authenticate: Bearer`); valid tokens lacking the required scope return **HTTP `403 Forbidden`** (`insufficient_scope`).

```bash
# Canonical JSON file or inline JSON format (recommended)
export BORESIGHT_API_TOKENS='[
  {"id": "ide-ro",      "token": "<32-byte-secret>", "scopes": ["read"]},
  {"id": "analyst-llm", "token": "<32-byte-secret>", "scopes": ["read", "write", "llm"]},
  {"id": "ops-admin",   "token": "<32-byte-secret>", "scopes": ["admin"]}
]'
```

---

## 4. Retrieval v3, Native C99 SIMD & 8 Model Profiles

- **Native C99 Int8 SIMD Kernel (`make native`)**: replaces the `143.7 MB` FP32 dense RAM cache with a `29.04 MB` Int8 matrix (`5.0x` RAM cut, `3.81 ms` 4-scope dense scoring) on Linux, macOS, and Windows, falling back transparently to NumPy if not compiled.
- **8 Hardware-Tiered Model Profiles**: `boresight models pull --profile <name>` supports:
  - `embedder-only` (~22 MiB `all-MiniLM-L6-v2` INT8 ONNX only)
  - `full` / `default-3b` (`Qwen2.5-Coder-3B-Instruct Q4_0` + MiniLM INT8, SHA-256 pinned)
  - `bge` (`bge-small-en-v1.5` INT8 ONNX)
  - `all` (default 3B LLM + MiniLM + BGE)
  - `edge` (`Qwen3-0.6B Q4_K_M` + MiniLM INT8, `>= 1 GB` RAM)
  - `workstation-7b` (`Qwen2.5-Coder-7B-Instruct Q4_K_M` + MiniLM INT8, `>= 16 GB` RAM)
  - `reranker-minilm` (optional `ms-marco-MiniLM-L-6-v2` INT8 cross-encoder; enable with `BORESIGHT_RERANKER=1`)

---

## 5. Windows Native vs WSL2 Guidance

| Mode | Best For | Key Setup & Caveats |
| :--- | :--- | :--- |
| **Native Windows (`scripts/install.ps1`)** | Zero-VM native PowerShell, MSVC/MinGW SIMD (`boresight_simd.dll`), Burp/Nuclei workflows | Run `.\scripts\install.ps1 -EmbedderOnly -AddToPath`. Emits `%LOCALAPPDATA%\Boresight\bin\boresight.cmd` shim; virtualenv scripts live at `.venv\Scripts\boresight.exe`. For ASMIE Win64 AVX2 assembly, build with MinGW-w64 (`-DASMIE_USE_ASM=ON`); MSVC builds portable C (`-DASMIE_USE_ASM=OFF`). Enable Developer Mode for `latest` symlinks (otherwise `latest.txt` fallback is used automatically). |
| **WSL2 (Ubuntu 24.04)** | Maximum ASMIE bare-metal AVX2 decode speed, Linux `seccomp-bpf` + Landlock (`BORESIGHT_ASMIE_SANDBOX=1`), Docker Compose | Clone inside the Linux ext4 filesystem (`~/boresight`, not `/mnt/c/...` for fast SQLite WAL & `mmap` I/O) and run `./scripts/install.sh`. |

---

## 6. Hardened systemd, Kubernetes, Homebrew, Nix & GitHub Action Updates

- **systemd (`deploy/boresight.service`, `deploy/boresight-refresh.service`)**: `BORESIGHT_MODELS_DIR=/var/lib/boresight/data/models` is now set explicitly (preventing `EROFS` under `ReadOnlyPaths=/opt/boresight`), `BORESIGHT_THREADS` auto-scales to physical cores by default, and `TasksMax` is raised from `64` to `256` to accommodate concurrent ONNX + ASMIE + `read_executor` threads.
- **Kubernetes (`deploy/k8s-deployment.yaml`)**: includes `512Mi` `emptyDir` scratch, optional `boresight-state-pvc` overlay template, scoped `NetworkPolicy` `namespaceSelector`/`podSelector` ingress templates, and documented Prometheus `ServiceMonitor` bearer auth when tokens are active.
- **Homebrew (`packaging/homebrew/boresight.rb`) & Nix (`flake.nix`)**: default mutable data/models/DB paths to XDG user directories (`XDG_DATA_HOME` / `XDG_STATE_HOME`) instead of read-only Cellar or `/nix/store`, and wire `BORESIGHT_ASMIE_LIB`, `BORESIGHT_ASMIE_PY_DIR`, and `BORESIGHT_SIMD_LIB`.
- **GitHub Action (`action.yml`)**: adds `baseline`, `fail-on-new`, and `pack-manifest-sha256` inputs, verifies pack SHA-256 on every cache hit via portable Python `hashlib` (Linux/macOS/Windows), caches only models + pack archive, and pins all Action `uses:` references to immutable 40-char commit SHAs.
