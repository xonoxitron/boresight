#!/usr/bin/env bash
# ==============================================================================
# End-to-End Bug Bounty Target Hunt Workflow (Boresight CLI)
# ==============================================================================
# Runs a reproducible, 100% offline pre-hunt intelligence sweep against a target
# program using `.venv/bin/boresight`:
#   1. Fast environment & DB integrity check (`boresight doctor --fast`)
#   2. Program-scoped hybrid search (`reports` + `sections`)
#   3. Rejected & duplicate precedent check (`--status informative`, `--status duplicate`)
#   4. Offensive payload & methodology lookup (`PayloadsAllTheThings`, `HackTricks`)
#   5. Optional `--with-llm` local ASMIE v0.4.0 grounded briefing (`boresight ask`)
#   6. Writes a clean Markdown hunt dossier under `/tmp` (or `--out`)
#
# Copy-paste usage (from repository root):
#   ./examples/03_cli_workflows/bug_bounty_hunt.sh
#   ./examples/03_cli_workflows/bug_bounty_hunt.sh --program GitLab --focus "project import SSRF"
#   ./examples/03_cli_workflows/bug_bounty_hunt.sh --program Shopify --focus "OAuth redirect" --with-llm
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLI="$REPO_ROOT/.venv/bin/boresight"

export BORESIGHT_OFFLINE=1
DB_PATH="$REPO_ROOT/data/boresight.db"
PROGRAM="Shopify"
FOCUS="SSRF webhook metadata bypass"
LIMIT=6
OUT_FILE="/tmp/boresight_hunt_dossier.md"
WITH_LLM=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --db)       DB_PATH="$2"; shift 2 ;;
    --program)  PROGRAM="$2"; shift 2 ;;
    --focus)    FOCUS="$2"; shift 2 ;;
    --limit)    LIMIT="$2"; shift 2 ;;
    --out)      OUT_FILE="$2"; shift 2 ;;
    --with-llm) WITH_LLM=1; shift ;;
    -h|--help)
      echo "Usage: bug_bounty_hunt.sh [--program NAME] [--focus QUERY] [--limit N] [--out FILE] [--db PATH] [--with-llm]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "================================================================================"
echo "  BORESIGHT CLI — Bug Bounty Hunt Workflow (100% Offline)"
echo "================================================================================"
echo "  Program : $PROGRAM"
echo "  Focus   : $FOCUS"
echo "  DB      : $DB_PATH"
echo "  Output  : $OUT_FILE"
echo ""

echo "[1/5] Verifying local DB & embedder health..."
"$CLI" doctor --db "$DB_PATH" --fast | grep -E '^\[(PASS|FAIL|WARN)\]|^Overall:'

echo ""
echo "[2/5] Program-scoped Hybrid Report Search ($PROGRAM)..."
"$CLI" search "$FOCUS" \
  --db "$DB_PATH" \
  --scope reports \
  --program "$PROGRAM" \
  --mode hybrid \
  --limit "$LIMIT" \
  --format table

echo ""
echo "[3/5] High-Signal Write-Up Passages ($PROGRAM, severity >= medium)..."
"$CLI" search "$FOCUS" \
  --db "$DB_PATH" \
  --scope sections \
  --program "$PROGRAM" \
  --min-severity medium \
  --mode hybrid \
  --limit "$LIMIT" \
  --format table

echo ""
echo "[4/5] Checking Informative / Duplicate Precedents (Avoid Known Rejection Traps)..."
echo "  --- Informative reports on $PROGRAM ---"
"$CLI" search "$FOCUS" \
  --db "$DB_PATH" \
  --scope reports \
  --program "$PROGRAM" \
  --status informative \
  --mode hybrid \
  --limit 4 \
  --format table

echo ""
echo "  --- Duplicate reports on $PROGRAM ---"
"$CLI" search "$FOCUS" \
  --db "$DB_PATH" \
  --scope reports \
  --program "$PROGRAM" \
  --status duplicate \
  --mode hybrid \
  --limit 4 \
  --format table

echo ""
echo "[5/5] Gathering Offensive Payloads & Methodology (PayloadsAllTheThings + HackTricks)..."
"$CLI" search "$FOCUS" --db "$DB_PATH" --scope techniques --source PayloadsAllTheThings --limit 3 --format table
echo ""
"$CLI" search "$FOCUS" --db "$DB_PATH" --scope techniques --source HackTricks --limit 3 --format table

# Assemble full Markdown hunt dossier
{
  echo "# Bug Bounty Hunt Dossier — $PROGRAM"
  echo ""
  echo "- **Focus**: \`$FOCUS\`"
  echo "- **Mode**: 100% Offline (\`BORESIGHT_OFFLINE=1\`)"
  echo "- **Reminder**: Verify program scope and policy before sending any test traffic."
  echo ""
  echo "## Top Program Reports"
  "$CLI" search "$FOCUS" --db "$DB_PATH" --scope reports --program "$PROGRAM" --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## Write-Up Reproduction Passages"
  "$CLI" search "$FOCUS" --db "$DB_PATH" --scope sections --program "$PROGRAM" --min-severity medium --mode hybrid --limit "$LIMIT" --format md
  echo ""
  echo "## PayloadsAllTheThings Reference"
  "$CLI" search "$FOCUS" --db "$DB_PATH" --scope techniques --source PayloadsAllTheThings --mode hybrid --limit 4 --format md
  echo ""
  echo "## HackTricks Methodology"
  "$CLI" search "$FOCUS" --db "$DB_PATH" --scope techniques --source HackTricks --mode hybrid --limit 4 --format md
} > "$OUT_FILE"

if [[ "$WITH_LLM" -eq 1 ]]; then
  echo ""
  echo "[LLM] Running local ASMIE v0.4.0 grounded analyst synthesis..."
  {
    echo ""
    echo "## Local ASMIE v0.4.0 Analyst Brief"
    "$CLI" ask "Summarize top $FOCUS attack vectors and bypass patterns seen on $PROGRAM with #report_id citations." \
      --db "$DB_PATH" \
      --program "$PROGRAM" \
      --max-tokens 256
  } | tee -a "$OUT_FILE"
fi

echo ""
echo "Dossier saved to $OUT_FILE ($(wc -l < "$OUT_FILE") lines, $(wc -c < "$OUT_FILE") bytes)."
