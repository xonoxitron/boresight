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
PYTHON="${BORESIGHT_PYTHON:-/usr/bin/python3.12}"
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
