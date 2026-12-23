# 03 — CLI & Shell Automation Workflows (`.venv/bin/boresight`)

Composable, 100% offline shell workflows built around `.venv/bin/boresight` (`search`, `doctor`, `pack`, `ask`, `triage`), `jq`, and `python3`.

Every script forces `BORESIGHT_OFFLINE=1` and reads `data/boresight.db` safely without modifying it. Temporary artifacts are written under `/tmp` (or `--out` / `--out-dir` if specified).

---

## Workflow Catalog

| Script | What It Does |
|---|---|
| [`bug_bounty_hunt.sh`](bug_bounty_hunt.sh) | End-to-end target recon dossier via CLI: doctor sanity -> program-scoped hybrid search -> high-signal write-up passages -> rejected/duplicate trap check -> PayloadsAllTheThings & HackTricks lookup -> optional `--with-llm` ASMIE analyst synthesis |
| [`purple_team_brief.sh`](purple_team_brief.sh) | Generates a complete Red-to-Blue Markdown security brief combining HackerOne disclosures + `MITRE-ATTACK` + `MITRE-CWE` + `MITRE-CAPEC` + `OWASP-CheatSheets` + `OWASP-WSTG` + `SigmaHQ` using `--source` and `--format md` |
| [`shell_pipelines_jq.sh`](shell_pipelines_jq.sh) | Five composable Unix JSON / JSONL automation pipelines (`--format json` & `--format jsonl` piped into `jq` and `python3`): CSV export, lateral source tally, CISA KEV + EPSS CVE filter, bounty leaderboard, and batch wordlist runner |
| [`airgapped_sync_and_pack.sh`](airgapped_sync_and_pack.sh) | Production template for refreshing corpora on an online staging box, rebuilding embeddings/trainsets/portable pack, SHA-256 + `ARAG v1` verification, and importing on an air-gapped machine (**defaults to `--dry-run`**, never hits the network!) |

---

## Quick Copy-Paste Commands

Run from the repository root (`/home/matteo/Development/cyber-asmie`):

```bash
./examples/03_cli_workflows/bug_bounty_hunt.sh --program Shopify --focus "SSRF webhook"
./examples/03_cli_workflows/purple_team_brief.sh --topic "SSRF cloud metadata bypass" --out /tmp/purple_brief.md
./examples/03_cli_workflows/shell_pipelines_jq.sh
./examples/03_cli_workflows/airgapped_sync_and_pack.sh           # safe --dry-run default + live local pack verify
```

---

## Handy CLI Output Formats

`.venv/bin/boresight search` supports four output modes out of the box:

- `--format table` (default) — compact human-readable terminal table
- `--format md` — Markdown report blocks ideal for appending into briefs/wikis
- `--format json` — structured envelope (`query`, `effective_mode`, `elapsed_ms`, `results[]`)
- `--format jsonl` — newline-delimited JSON objects ideal for `jq`, `awk`, `xargs`, and streaming pipelines
