#!/usr/bin/env bash
# ==============================================================================
# Purple-Team Red-to-Blue Markdown Dossier Generator (Boresight CLI)
# ==============================================================================
# Uses `.venv/bin/boresight search --source ... --format md` to build a single,
# shareable Red/Blue security dossier spanning:
#   - Disclosed HackerOne Reports & Write-up Passages
#   - MITRE-ATTACK (adversary tactics & mitigations)
#   - MITRE-CWE & MITRE-CAPEC (weakness taxonomy & attack patterns)
#   - OWASP-CheatSheets (defensive engineering remediation)
#   - OWASP-WSTG (verification test procedures)
#   - SigmaHQ (SIEM detection rules)
#
# Copy-paste usage (from repository root):
#   ./examples/03_cli_workflows/purple_team_brief.sh
#   ./examples/03_cli_workflows/purple_team_brief.sh --topic "SQL injection authentication bypass" --out /tmp/sqli_brief.md
#   ./examples/03_cli_workflows/purple_team_brief.sh --topic "JWT algorithm confusion" --limit 5
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLI="$REPO_ROOT/.venv/bin/boresight"

export BORESIGHT_OFFLINE=1
DB_PATH="$REPO_ROOT/data/boresight.db"
TOPIC="SSRF cloud metadata bypass"
LIMIT=4
OUT_FILE="/tmp/boresight_purple_team_brief.md"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --db)    DB_PATH="$2"; shift 2 ;;
    --topic) TOPIC="$2"; shift 2 ;;
    --limit) LIMIT="$2"; shift 2 ;;
    --out)   OUT_FILE="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: purple_team_brief.sh [--topic QUERY] [--limit N] [--out FILE] [--db PATH]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$(dirname "$OUT_FILE")"

echo "Generating Purple-Team Brief for: \"$TOPIC\" -> $OUT_FILE"

{
  echo "# Purple-Team Security Brief: $TOPIC"
  echo ""
  echo "- **Generated**: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "- **Engine**: Boresight CLI (100% Offline, Hybrid Dense Int8 + FTS5 BM25 RRF)"
  echo "- **Database**: \`$DB_PATH\`"
  echo ""
  echo "---"
  echo ""
  echo "## Part 1 — Offensive Precedent (Disclosed HackerOne Reports)"
  echo ""
  "$CLI" search "$TOPIC" --db "$DB_PATH" --scope reports --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Part 2 — Exploitation Passages (HackerOne Write-Ups)"
  echo ""
  "$CLI" search "$TOPIC" --db "$DB_PATH" --scope sections --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Part 3 — Threat Modeling (MITRE ATT&CK)"
  echo ""
  "$CLI" search "$TOPIC" --db "$DB_PATH" --scope techniques --source MITRE-ATTACK --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Part 4 — Root Cause & Attack Patterns (MITRE CWE + CAPEC)"
  echo ""
  "$CLI" search "$TOPIC" --db "$DB_PATH" --scope techniques --source MITRE-CWE --mode hybrid --limit "$LIMIT" --format md
  echo ""
  "$CLI" search "$TOPIC" --db "$DB_PATH" --scope techniques --source MITRE-CAPEC --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Part 5 — Defensive Engineering Remediation (OWASP CheatSheets)"
  echo ""
  "$CLI" search "$TOPIC prevention allowlist" --db "$DB_PATH" --scope techniques --source OWASP-CheatSheets --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Part 6 — Verification & QA Testing (OWASP WSTG)"
  echo ""
  "$CLI" search "testing $TOPIC" --db "$DB_PATH" --scope techniques --source OWASP-WSTG --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Part 7 — SIEM Detection Rules (SigmaHQ)"
  echo ""
  "$CLI" search "$TOPIC web attack suspicious request" --db "$DB_PATH" --scope techniques --source SigmaHQ --mode hybrid --limit "$LIMIT" --format md
} > "$OUT_FILE"

LINES="$(wc -l < "$OUT_FILE")"
BYTES="$(wc -c < "$OUT_FILE")"
HEADINGS="$(grep -c '^## ' "$OUT_FILE")"
echo "Done: wrote $OUT_FILE ($HEADINGS sections, $LINES lines, $BYTES bytes)."
echo ""
echo "--- Preview (first 45 lines) ---"
head -n 45 "$OUT_FILE"
