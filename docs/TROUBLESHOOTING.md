# Boresight Cross-Platform Troubleshooting Guide (`v0.5.0`)

Quick root-cause fixes for common build, runtime, platform, container, and ingestion issues. Always start diagnostics with:

```bash
BORESIGHT_OFFLINE=1 .venv/bin/boresight doctor --fast --json
```

---

## 1. Platform & Native Library Issues (Linux, macOS, Windows)

### macOS: Gatekeeper / Unsigned `libasmie.dylib` or Apple Silicon NEON Build
- **Symptom**: `OSError: dlopen(.../libasmie.dylib): code signature not valid` or `Library not loaded`.
- **Fix**:
  1. Build natively on the host with Xcode CLT (`xcode-select --install && make asmie && make native`).
  2. If transferring a pre-built release tarball, clear the quarantine attribute and ad-hoc sign locally:
     ```bash
     xattr -dr com.apple.quarantine libasmie.dylib libboresight_simd.dylib
     codesign --force --sign - libasmie.dylib libboresight_simd.dylib
     ```
  3. Override resolution explicitly via `export BORESIGHT_ASMIE_LIB=/path/to/libasmie.dylib`.

### Windows: MinGW vs MSVC Build, `.dll` Path, SQLite Readonly URI & Symlinks
- **Symptom 1**: `cmake --build asmie/build` puts `asmie.dll` under `asmie/build/Release/` (MSVC multi-config generator).
- **Fix 1**: Use `--config Release` and `-C Release` (already automated in `make asmie` and `scripts/install.ps1`). For Win64 AVX2 assembly kernels, build with MinGW-w64 (`-G "MinGW Makefiles" -DASMIE_USE_ASM=ON`); for MSVC, pass `-DASMIE_USE_ASM=OFF`.
- **Symptom 2**: `OSError: [WinError 1314] A required privilege is not held by the client` during `boresight pack export` (`latest` symlink).
- **Fix 2**: Enable Windows Developer Mode, or rely on Boresight's automatic `latest.txt` pointer fallback when symlinks are disallowed.
- **Symptom 3**: Python virtualenv scripts live under `.venv\Scripts\boresight.exe` (not `.venv/bin/boresight`). `examples/04_mcp_clients/bootstrap_mcp.sh` and `tests/conftest.py` detect `.venv/Scripts/` automatically.

### Linux: `libasmie.so` Not Found or `boresight_simd` Fallback
- **Symptom**: `boresight doctor` reports ASMIE unavailable or SIMD falling back to NumPy.
- **Fix**:
  1. Ensure the `asmie/` submodule is initialized: `git submodule update --init --recursive`.
  2. Compile both native libraries: `make asmie && make native`.
  3. Verify resolution order: `BORESIGHT_ASMIE_LIB` -> `ASMIE_LIB_PATH` -> `asmie/build/` -> `asmie/build/native/` -> `/usr/local/lib`.

---

## 2. Docker, Kubernetes & SQLite WAL Lock Issues

### `sqlite3.OperationalError: attempt to write a readonly database` in Docker
- **Cause**: Host `./data` is owned by UID `1000`, while the hardened container runs as non-root UID `65532` and mounts `/data:ro`.
- **Fix**:
  - For read-only serving (search, Command Deck, hunt, enrich, MCP): keep `BORESIGHT_READONLY=1`, mount `-v $(pwd)/data:/data:ro`, and size `/tmp` to at least `512m` (`--tmpfs /tmp:size=512m,noexec,nosuid,nodev`) with `BORESIGHT_WORK_DIR=/tmp/boresight`.
  - To also persist receipts, agent sessions, and engagement workspaces while keeping `boresight.db` immutable `:ro`, mount a writable state directory owned by `65532:65532` and set `BORESIGHT_STATE_DB=/state/boresight-state.db` + `BORESIGHT_WORK_DIR=/state/work` (or launch the built-in Compose `overlay` profile: `docker compose -f deploy/docker-compose.yml --profile overlay up --build boresight-overlay`).
  - If you need full writable corpus writes inside Docker, `chown -R 65532:65532 ./data` and set `BORESIGHT_READONLY=0`.

### Container Healthcheck Returns `503` on `/readyz`
- **Cause**: `/data/boresight.db` is missing or not readable by UID `65532` (check file permissions `0644` and parent dir `0755`).
- **Fix**: Verify the bind mount inside the container (`docker exec boresight ls -la /data`) and inspect JSON startup logs (`docker logs boresight`).

---

## 3. ASMIE Performance, HTTP `503` Pool Saturation & Memory

### Slow Tokenization (~4.7 s Latency Spike)
- **Cause**: Direct custom script called `ctx.generate(str)` or `model.tokenize(str)` instead of HF Rust `tokenizers`.
- **Fix**: Always encode with `tokenizers.Tokenizer.from_file("data/models/llm/qwen2.5-coder-3b-instruct.tokenizer.json")` (`0.64 ms`) and invoke `ctx.generate_tokens(ids, stop_token_id=151645)`.

### HTTP `503 Service Unavailable` Under Concurrent LLM Requests
- **Cause**: `AsmieRuntime` defaults to `BORESIGHT_CTX_POOL=1` (1 active Qwen2.5 context to keep RAM compact) and fails fast when the waiter queue or `BORESIGHT_POOL_TIMEOUT` (`120s`) saturates.
- **Fix**:
  - On hosts with >= 16 GiB RAM and >= 8 physical cores, increase `BORESIGHT_CTX_POOL=2` and split `BORESIGHT_THREADS=4` per context.
  - Note: hyper-threaded oversubscription (`12` threads on a `6`-core CPU) slows ASMIE decode down; keep `BORESIGHT_THREADS <= physical_cores` (default auto-scales to `min(6, max(1, ncpu // 2))`).
  - For retrieval/hunt/enrich workloads that do not require generative synthesis, run with `--embedder-only` (zero LLM latency, `~28.7 MiB` Int8 vectors with native SIMD kernel).

### HTTP `401`, `403`, `413`, or `429` Responses
- **`401 Unauthorized`**: `BORESIGHT_API_TOKEN` or `BORESIGHT_API_TOKENS` is active. Pass `Authorization: Bearer <token>` or `x-api-key: <token>` (or enter it in the Web UI unlock modal).
- **`403 Forbidden` on `/api/mcp`**: Browser/client sent an `Origin` header not matching `http://127.0.0.1:8787` or `BORESIGHT_ALLOWED_ORIGINS`. Add your trusted origin or use Stdio MCP (`boresight mcp-stdio --readonly`).
- **`413 Payload Too Large`**: Request exceeded streaming body cap (`64 KiB` MCP, `10 MiB` `/enrich`, `1 MiB` other POST/PUT endpoints). Split large scan exports or run `boresight enrich` via CLI.
- **`429 Too Many Requests`**: `BORESIGHT_RATE_LIMIT_RPM` triggered; respect `Retry-After` or raise the limit for trusted internal clients.

---

## 4. Explicit Online Ingestion & Model Pull Errors

### Cloudflare `403` / `429` During HackerOne Phase B Backfill
- **Cause**: Polling `hackerone.com/reports/<id>.json` too aggressively triggers temporary rate limits.
- **Fix**: Boresight's Phase B fetcher checkpoints every report cleanly in `reports` (`detail_fetched_at`) and pauses gracefully. Resume later with slower pacing:
  ```bash
  .venv/bin/python scripts/boresight_ingest.py h1-details --gap 1200
  ```
  Or skip multi-hour scraping altogether by importing a pre-built SHA-256-verified Portable Knowledge Pack (`boresight pack import boresight-pack.tar.gz`).

### Model Download Interrupted or SHA-256 Mismatch
- **Fix**: `boresight models pull` supports HTTP Range resume using atomic `.part` files. Re-run `.venv/bin/boresight models pull --profile full`; if a corrupted partial file persists, pass `--force` to restart cleanly and re-verify against `KNOWN_MODEL_SHA256`.

---

## 5. Offline UI & Playwright Test Debugging

- **Blank SPA or `"spa_built": false`**: Build the offline frontend bundle via `make frontend` (requires Node 20+/22+) and verify `frontend/dist/index.html` exists.
- **Playwright `executable doesn't exist`**: Install the UI extra and Chromium browser once:
  ```bash
  .venv/bin/pip install -e ".[dev,ui-test]"
  .venv/bin/python -m playwright install chromium
  ```
- **CSP Console Warnings**: Never add external `<script>`, `<link>`, or font URLs to `frontend/`; audit with `python3 scripts/check_repo.py --check-frontend-dist`.
