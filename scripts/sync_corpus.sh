#!/usr/bin/env bash
# Boresight resumable offline corpus synchronization helper.
# Usage:
#   scripts/sync_corpus.sh --phase-a   # Fast seed: 15,316 CSV + top 250 H1 JSON + all feeds + index + verify
#   scripts/sync_corpus.sh --phase-b   # Full resumable backfill of ALL pending HackerOne reports
#   scripts/sync_corpus.sh --lateral   # Ingest all 10 lateral complementary infosec corpora
#   scripts/sync_corpus.sh --full      # Phase A + lateral + Phase B
#   scripts/sync_corpus.sh --status    # Print corpus & disk telemetry
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -n "${BORESIGHT_PYTHON:-}" ]]; then
  PYTHON="$BORESIGHT_PYTHON"
elif [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PYTHON="$REPO_ROOT/.venv/bin/python"
elif command -v python3.12 >/dev/null 2>&1; then
  PYTHON="$(command -v python3.12)"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON="$(command -v python3)"
else
  echo "[boresight] ERROR: No Python 3 interpreter found. Run 'make setup' first." >&2
  exit 1
fi

if [[ ! -x "$PYTHON" ]]; then
  echo "[boresight] ERROR: Python interpreter is not executable: $PYTHON" >&2
  exit 1
fi

CLI="$REPO_ROOT/scripts/boresight_ingest.py"

MODE="${1:---full}"
shift || true

case "$MODE" in
  --phase-a)
    exec "$PYTHON" "$CLI" phase-a "$@"
    ;;
  --phase-b)
    exec "$PYTHON" "$CLI" phase-b "$@"
    ;;
  --lateral)
    exec "$PYTHON" "$CLI" lateral "$@"
    ;;
  --full)
    "$PYTHON" "$CLI" phase-a "$@"
    "$PYTHON" "$CLI" lateral
    exec "$PYTHON" "$CLI" phase-b
    ;;
  --status)
    exec "$PYTHON" "$CLI" status "$@"
    ;;
  --verify)
    exec "$PYTHON" "$CLI" verify "$@"
    ;;
  *)
    exec "$PYTHON" "$CLI" "$MODE" "$@"
    ;;
esac
