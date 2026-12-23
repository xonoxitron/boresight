# Contributing to Boresight

Thank you for contributing to **Boresight**! Whether you are adding a lateral infosec corpus
adapter, refining hybrid RRF ranking, tightening ASMIE v0.4.0 inference performance, improving
the radial atlas UI, or expanding MCP / SDK / `ARAG v1` integrations, we welcome high-craft,
empirical pull requests.

---

## Core Engineering Invariants

Every pull request must preserve Boresight's non-negotiable guarantees:

1. **Strict Offline Runtime (`BORESIGHT_OFFLINE=1` Default)**:
   - Core runtime modules (`backend/boresight/{core,engine,api,sdk.py}`) and the web frontend
     (`frontend/src/`, `frontend/dist/`) MUST perform **zero** outbound HTTP requests and load
     **zero** remote fonts, scripts, images, or CDNs.
   - All network-touching ingestion code belongs exclusively under `backend/boresight/ingest/`
     and explicit sync scripts under `scripts/`.
2. **ASMIE v0.4.0 Bare-Metal Contract**:
   - Never call `ctx.generate(str)` or `model.tokenize(str)` on large-vocab models like
     Qwen2.5-Coder-3B (linear-scan C BPE is ~4.7 s vs `0.64 ms` HF Rust `tokenizers`).
   - Always encode/decode with HF Rust `tokenizers` and call
     `ctx.generate_tokens(ids, stop_token_id=151645)` with `threads=6`, `kv_dtype="i8"`, and
     `ASPX` prefix caching.
   - Keep `asmie/` pinned cleanly as the upstream `xonoxitron/asmie` submodule; do not fork
     or patch files inside `asmie/` from Boresight PRs (upstream assembly/C99 fixes to
     [`xonoxitron/asmie`](https://github.com/xonoxitron/asmie)).
3. **Database, FTS5 & Safety Discipline**:
   - Never use `INSERT OR REPLACE` on tables synchronized with external-content FTS5 tables
     (use `ON CONFLICT(...) DO UPDATE` so rowids and FTS5 triggers stay consistent).
   - Never let tests or examples mutate a developer's live `data/boresight.db` (open with
     `readonly=True` or operate on an online SQLite backup in a temporary directory).
   - Never commit large datasets, model weights, SQLite files, or secrets (`data/.receipt_key`).
4. **Prompt-Injection & XSS Hardening**:
   - Fence all untrusted report or feed text inside `<untrusted_report_content>` delimiters
     and run ChatML control-token neutralization before passing text to ASMIE.
   - Keep raw HTML disabled in browser Markdown rendering and neutralize external `<img>`
     beacons into safe outbound links.
5. **Empirical Style & Responsible Use**:
   - Every benchmark, scale count, or claim in docs must be reproducible via code or tests.
   - No weaponized exploits or unauthorized-target tooling. All examples target local labs,
     publicly disclosed write-ups, or synthetic fixtures.

---

## Development Setup

```bash
git clone --recurse-submodules https://github.com/xonoxitron/boresight.git
cd boresight

# 1. Build ASMIE v0.4.0 shared library & run its CTest suite
make asmie

# 2. Create Python 3.12 virtualenv & install Boresight editable
make setup

# 3. Build offline frontend bundle (TypeScript check + Vite production build)
make frontend

# 4. Run repository hygiene & offline integrity audit
make audit
```

---

## Verification Checklist Before Opening a PR

Run the applicable verification targets locally:

```bash
# 1. Repo hygiene, secrets, SVG/PNG XML, JSON, links & zero-CDN check
make audit

# 2. Python backend syntax & pytest suite
make test

# 3. Frontend strict TypeScript check + production build
make frontend

# 4. Fast offline examples smoke suite (when local corpus/models are provisioned)
make test-examples

# 5. Bare-metal doctor check
make doctor
```

---

## Pull Request Workflow

1. Fork the repository and create a focused branch (`feat/sigma-filter`, `fix/rrf-tiebreak`,
   `docs/mcp-zed`).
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
