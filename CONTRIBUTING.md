# Contributing to Boresight

Thank you for contributing to **Boresight**! Whether you are adding a lateral infosec corpus
adapter, refining hybrid RRF retrieval or C99 SIMD kernels, tightening ASMIE v0.4.0 inference
performance, improving the 5-Lens Command Deck UI, or expanding MCP / SDK / `ARAG v1`
integrations, we welcome high-craft, empirical pull requests.

---

## Core Engineering Invariants

Every pull request must preserve Boresight's non-negotiable guarantees:

1. **Strict Offline Runtime (`BORESIGHT_OFFLINE=1` Default)**:
   - Core runtime modules (`backend/boresight/{core,engine,api,sdk.py}`) and the web frontend
     (`frontend/src/`, `frontend/dist/`, `/api/docs`) MUST perform **zero** outbound HTTP
     requests and load **zero** remote fonts, scripts, images, or CDNs.
   - All network-touching ingestion and verified model-download code belongs exclusively under
     `backend/boresight/ingest/`, `backend/boresight/models.py`, and explicit sync scripts under
     `scripts/`.
2. **ASMIE v0.4.0 Bare-Metal & Native SIMD Contract**:
   - Never call `ctx.generate(str)` or `model.tokenize(str)` on large-vocab models like
     Qwen2.5-Coder-3B (linear-scan C BPE is ~4.7 s vs `0.64 ms` HF Rust `tokenizers`).
   - Always encode/decode with HF Rust `tokenizers` and call
     `ctx.generate_tokens(ids, stop_token_id=151645)` with `kv_dtype="i8"`, `ASPX` prefix
     caching, and dynamic physical-core threading (`min(6, max(1, ncpu // 2))`).
   - Keep `asmie/` pinned cleanly as the upstream `xonoxitron/asmie` submodule; do not fork
     or patch files inside `asmie/` from Boresight PRs (upstream assembly/C99 fixes go to
     [`xonoxitron/asmie`](https://github.com/xonoxitron/asmie)).
3. **Database, FTS5 & Safety Discipline**:
   - Never use `INSERT OR REPLACE` on tables synchronized with external-content FTS5 tables
     (use `ON CONFLICT(...) DO UPDATE` so rowids and FTS5 triggers stay consistent).
   - Never let tests or examples mutate a developer's live `data/boresight.db` (open with
     `readonly=True` or operate on an online SQLite backup in a temporary directory).
   - Use Windows-safe SQLite readonly URIs (`path.resolve().as_uri() + "?mode=ro"`).
   - Never commit large datasets, model weights, SQLite files, or secrets (`data/.receipt_key`).
4. **Prompt-Injection, XXE, Archive & XSS Hardening**:
   - Fence all untrusted report, feed, triage, and tool-output text inside nonce-delimited
     untrusted tags and strip ChatML control tokens + invisible Unicode bidi characters before
     passing text to ASMIE across all 7 LLM routes.
   - Parse XML strictly with `defusedxml` (`forbid_dtd=True`, `forbid_entities=True`,
     `forbid_external=True`); never import raw `xml.etree.ElementTree` for untrusted input.
   - Keep raw HTML disabled in browser Markdown rendering and neutralize external `<img>`
     beacons into safe outbound links.
5. **Typography, Version Parity, Path Hygiene & Responsible Use**:
   - **Zero em-dashes (`U+2014`)** anywhere in tracked text files (enforced by CI).
   - **Zero personal filesystem paths** (`/home/<user>`, `/Users/<user>`) anywhere in code,
     tests, configs, or docs (enforced by CI).
   - Maintain exact **version parity** across all tracked manifests (`pyproject.toml`,
     `__init__.py`, `CHANGELOG.md`, `frontend/package*.json`, `Makefile`, `deploy/*`,
     `packaging/homebrew/boresight.rb`, `SECURITY.md`, `Cargo.toml`, and Docker/CI scripts).
   - Every benchmark, scale count, or claim in docs must be reproducible via code or tests.
   - No weaponized exploits or unauthorized-target tooling. All examples target local labs,
     publicly disclosed write-ups, or synthetic fixtures.

---

## Development Setup

```bash
git clone --recurse-submodules https://github.com/xonoxitron/boresight.git
cd boresight

# 1. Create Python 3.12 virtualenv & install Boresight editable
make setup

# 2. Build ASMIE v0.4.0 shared library (+ CTest) and native C99 Int8 SIMD kernel
make asmie
make native

# 3. Build offline 5-Lens Command Deck frontend bundle (TypeScript + Vitest + Vite)
make frontend

# 4. Run repository hygiene, version-parity, personal-path & offline integrity audit
make audit
```

---

## Verification Checklist Before Opening a PR

Run the applicable verification targets locally:

```bash
# 1. Repo hygiene, version parity, zero-em-dash (U+2014), personal-path, secrets, SVG/PNG, JSON, links & zero-CDN gate
make audit
python3 scripts/check_repo.py --strict-security --check-frontend-dist

# 2. Offline read-only Retrieval & SQL SLA benchmark harness
make eval EVAL_FLAGS=--strict

# 3. Python backend syntax & pytest verification suite
make test

# 4. Frontend strict TypeScript check, Vitest unit tests & production build
make test-frontend

# 5. Fast offline examples smoke suite (when local corpus/models are provisioned)
make test-examples

# 6. Bare-metal doctor check
make doctor
```

---

## Pull Request Workflow

1. Fork the repository and create a focused branch (`feat/sigma-filter`, `fix/rrf-tiebreak`,
   `docs/mcp-codex`).
2. Keep commits atomic and explain *why* as well as *what*.
3. Do not commit files under `data/`, `.venv/`, `frontend/node_modules/`, `frontend/dist/`,
   or `asmie/build/`.
4. Complete the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md) with exact test
   output.
5. By submitting a contribution, you agree that your work is licensed under the repository's
   [MIT License](LICENSE).

---

## Security Issues

Never open a public GitHub issue for a suspected security vulnerability. Follow
[`SECURITY.md`](SECURITY.md) for private coordinated disclosure.
