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

DATA_DIR="${BORESIGHT_DATA_DIR:-$REPO_ROOT/data}"
DB_PATH="${BORESIGHT_DB:-$DATA_DIR/boresight.db}"
MODELS_DIR="${BORESIGHT_MODELS_DIR:-$DATA_DIR/models}"
TRAINSET_DIR="${BORESIGHT_TRAINSET_DIR:-$DATA_DIR/trainset}"
PORTABLE_DIR="${BORESIGHT_PORTABLE_DIR:-$DATA_DIR/portable}"

export BORESIGHT_DATA_DIR="$DATA_DIR"
export BORESIGHT_DB="$DB_PATH"
export BORESIGHT_MODELS_DIR="$MODELS_DIR"

MODE="${1:---full}"
shift || true

get_data_stamp() {
  "$PYTHON" "$CLI" --db "$DB_PATH" data-stamp 2>/dev/null || true
}

case "$MODE" in
  --phase-a)
    exec "$PYTHON" "$CLI" --db "$DB_PATH" phase-a "$@"
    ;;
  --phase-b)
    exec "$PYTHON" "$CLI" --db "$DB_PATH" phase-b "$@"
    ;;
  --lateral)
    exec "$PYTHON" "$CLI" --db "$DB_PATH" lateral "$@"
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
    "$PYTHON" "$CLI" --db "$DB_PATH" phase-a --skip-index "${PHASE_A_ARGS[@]}"
    "$PYTHON" "$CLI" --db "$DB_PATH" lateral --profile "$LATERAL_PROFILE"
    "$PYTHON" "$CLI" --db "$DB_PATH" phase-b
    STAMP_AFTER="$(get_data_stamp)"

    if [[ "$WITH_PACK" -eq 1 ]]; then
      if [[ -n "$STAMP_BEFORE" && "$STAMP_BEFORE" == "$STAMP_AFTER" ]]; then
        echo "[boresight] Corpus unchanged (data_at=$STAMP_AFTER); skipping no-op embed/pack rebuild."
      else
        echo "[boresight] Corpus updated ($STAMP_BEFORE -> $STAMP_AFTER); running incremental embed + portable pack build."
        "$PYTHON" "$PIPELINE_CLI" all \
          --db "$DB_PATH" \
          --trainset-dir "$TRAINSET_DIR" \
          --portable-dir "$PORTABLE_DIR"
      fi
    fi
    ;;
  --status)
    exec "$PYTHON" "$CLI" --db "$DB_PATH" status "$@"
    ;;
  --verify)
    exec "$PYTHON" "$CLI" --db "$DB_PATH" verify "$@"
    ;;
  *)
    exec "$PYTHON" "$CLI" --db "$DB_PATH" "$MODE" "$@"
    ;;
esac
