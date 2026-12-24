#!/usr/bin/env bash
# Boresight resumable offline corpus synchronization helper.
# Usage:
#   scripts/sync_corpus.sh --phase-a            # Fast seed: CSV + top 250 H1 JSON + feeds + index + verify
#   scripts/sync_corpus.sh --phase-b            # Full resumable backfill of ALL pending HackerOne reports
#   scripts/sync_corpus.sh --lateral [--profile core|cloud|blue|full]
#   scripts/sync_corpus.sh --full [--profile core|cloud|blue|full] [--with-pack]
#   scripts/sync_corpus.sh --refresh [--profile core|cloud|blue|full] [--with-pack]
#   scripts/sync_corpus.sh --status             # Print corpus & disk telemetry
#   scripts/sync_corpus.sh --verify             # Run SQLite + FK + 6x FTS5 integrity checks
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
PIPELINE_CLI="$REPO_ROOT/scripts/boresight_pipeline.py"

MODE="${1:---full}"
shift || true

get_data_stamp() {
  "$PYTHON" "$CLI" data-stamp 2>/dev/null || true
}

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
  --full|--refresh)
    LATERAL_PROFILE="${BORESIGHT_LATERAL_PROFILE:-core}"
    WITH_PACK=0
    PHASE_A_ARGS=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --profile)
          LATERAL_PROFILE="${2:-core}"
          shift 2
          ;;
        --with-pack)
          WITH_PACK=1
          shift
          ;;
        *)
          PHASE_A_ARGS+=("$1")
          shift
          ;;
      esac
    done

    STAMP_BEFORE="$(get_data_stamp)"
    # Pass --skip-index to phase-a so run_full_index executes ONCE (at end of phase-b),
    # eliminating the duplicate full-corpus indexing pass.
    "$PYTHON" "$CLI" phase-a --skip-index "${PHASE_A_ARGS[@]}"
    "$PYTHON" "$CLI" lateral --profile "$LATERAL_PROFILE"
    "$PYTHON" "$CLI" phase-b
    STAMP_AFTER="$(get_data_stamp)"

    if [[ "$WITH_PACK" -eq 1 ]]; then
      if [[ -n "$STAMP_BEFORE" && "$STAMP_BEFORE" == "$STAMP_AFTER" ]]; then
        echo "[boresight] Corpus unchanged (data_at=$STAMP_AFTER); skipping no-op embed/pack rebuild."
      else
        echo "[boresight] Corpus updated ($STAMP_BEFORE -> $STAMP_AFTER); running incremental embed + portable pack build."
        "$PYTHON" "$PIPELINE_CLI" all
      fi
    fi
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
