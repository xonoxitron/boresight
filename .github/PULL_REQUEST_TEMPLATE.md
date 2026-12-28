## Summary

Briefly explain what this PR changes and why.

Closes #(issue)

## Type of Change

- [ ] ASMIE v0.5.0 runtime / `.asml` LoRA / `AsmieRadixCache` / `AsmieGrammarCache` / speculative tree / kernel sandbox
- [ ] Hybrid retrieval / C99 SIMD Int8 kernel / ONNX INT8 embeddings / `ARAG v1` portable pack
- [ ] MCP server (`stdio` / Streamable HTTP, 20 tools `--profile core|full` + 5 resources), OpenAI `/v1/*`, Ollama `/api/*`, Anthropic `/v1/messages`, REST v1, Python SDK, or CLI (`hunt` / `enrich` / `triage` / `sync`)
- [ ] Corpus ingestion, lateral infosec sources, or 5-track ML trainsets
- [ ] 5-Lens Optical Command Deck, Interactive `/enrich`, Engagement Workspace & Analyst UI (`frontend/`)
- [ ] Examples, documentation, CI/CD, packaging (Homebrew / Nix / Action), or deployment (`deploy/`)

## Verification Checklist

Please confirm every applicable gate passed locally:

- [ ] `python3 scripts/check_repo.py --strict-security` passes with 0 errors (zero `U+2014` em-dashes, zero personal paths, full version parity, zero secrets/CDN leaks)
- [ ] `make eval EVAL_FLAGS=--strict` passes Retrieval & SQL SLAs (when corpus is present)
- [ ] `make test` passes (offline, without mutating live `data/boresight.db`)
- [ ] `make test-frontend` (`tsc --noEmit`, Vitest unit tests, `vite build`, zero CDN URLs) passes
- [ ] Strict `BORESIGHT_OFFLINE=1` invariant preserved in `backend/boresight/{core,engine,api,sdk.py}`, `/api/docs`, and `frontend/`
- [ ] Prompt-injection fencing, ChatML neutralization, `defusedxml` XXE blocking, and safe Markdown rendering intact
- [ ] No large binaries, SQLite databases, model weights, or secrets (`data/.receipt_key`) staged
- [ ] Documentation (`README.md`, `AGENTS.md`, `llms.txt`, `docs/`, `CHANGELOG.md`) updated if CLI/API/MCP contracts changed

## Test Output

```text
Paste concise command output (make audit, make eval, pytest, make test-frontend, or examples smoke)
```
