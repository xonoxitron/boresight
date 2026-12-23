## Summary

Briefly explain what this PR changes and why.

Closes #(issue)

## Type of Change

- [ ] ASMIE v0.4.0 runtime / `.asml` LoRA / `ASPX` prefix cache / grammar decoding
- [ ] Hybrid retrieval / ONNX INT8 embeddings / `ARAG v1` portable pack
- [ ] MCP server (`stdio` / HTTP), OpenAI `/v1/*`, REST v1, Python SDK, or CLI
- [ ] Corpus ingestion, lateral infosec sources, or 5-track ML trainsets
- [ ] Radial Atlas & Analyst Workbench UI (`frontend/`)
- [ ] Examples, documentation, CI/CD, or deployment (`deploy/`)

## Verification Checklist

Please confirm every applicable gate passed locally:

- [ ] `make audit` (`python3 scripts/check_repo.py`) passes with 0 errors
- [ ] `make test` passes (offline, without mutating live `data/boresight.db`)
- [ ] `make frontend` (`tsc --noEmit && vite build`) passes with zero external font/CDN URLs
- [ ] Strict `BORESIGHT_OFFLINE=1` invariant preserved in `backend/boresight/{core,engine,api,sdk.py}` and `frontend/`
- [ ] Prompt-injection fencing (`<untrusted_report_content>`) and ChatML token neutralization intact
- [ ] No large binaries, SQLite databases, model weights, or secrets (`data/.receipt_key`) staged
- [ ] Documentation (`README.md`, `AGENTS.md`, `llms.txt`, `CHANGELOG.md`) updated if CLI/API/MCP contracts changed

## Test Output

```text
Paste concise command output (make audit, pytest, frontend build, or examples smoke)
```
