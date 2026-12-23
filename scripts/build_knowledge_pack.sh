#!/usr/bin/env bash
set -euo pipefail

# Boresight 360° Offline Pipeline Runner:
#   1. Incremental 6x1T ONNX INT8 embedding across all 5 scopes
#   2. 5-track leakage-free ML trainset + PEFT->ASMIE .asml LoRA recipe
#   3. Standalone 360° Portable Knowledge Pack export (DB + JSONL.gz + Int8 bins)
#   4. Full cryptographic SHA-256 + SQLite + FTS5 + binary vector verification

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PY="${BORESIGHT_PYTHON:-/usr/bin/python3.12}"

if [[ ! -x "${PY}" ]]; then
  PY="$(command -v python3)"
fi

DB_PATH="${BORESIGHT_DB:-${REPO_ROOT}/data/boresight.db}"
MODEL="${BORESIGHT_EMBED_MODEL:-all-MiniLM-L6-v2}"
WORKERS="${BORESIGHT_EMBED_WORKERS:-6}"
BATCH_SIZE="${BORESIGHT_EMBED_BATCH:-32}"
MAX_LEN="${BORESIGHT_EMBED_MAXLEN:-256}"

echo "[boresight] Running full 360° corpus pipeline (DB=${DB_PATH}, model=${MODEL}, workers=${WORKERS})" >&2

PYTHONPATH="${REPO_ROOT}/backend" "${PY}" "${REPO_ROOT}/scripts/boresight_pipeline.py" all \
  --db "${DB_PATH}" \
  --model "${MODEL}" \
  --workers "${WORKERS}" \
  --batch-size "${BATCH_SIZE}" \
  --max-length "${MAX_LEN}" \
  "$@"
