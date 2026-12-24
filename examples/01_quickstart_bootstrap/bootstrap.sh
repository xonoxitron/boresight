#!/usr/bin/env bash
# ==============================================================================
# Boresight 1-Command Environment Bootstrapper & Sanity Check
# ==============================================================================
# Verifies the local Boresight stack (.venv, ASMIE v0.4.0 native library, GGUF +
# HF tokenizer, ONNX INT8 embedder, data/boresight.db, portable pack, offline
# frontend SPA), runs `boresight doctor`, executes a live offline hybrid search
# smoke test, and prints ready-to-paste quickstart commands.
#
# Copy-paste usage (from repository root):
#   ./examples/01_quickstart_bootstrap/bootstrap.sh
#   ./examples/01_quickstart_bootstrap/bootstrap.sh --full-check
#   ./examples/01_quickstart_bootstrap/bootstrap.sh --serve
#   ./examples/01_quickstart_bootstrap/bootstrap.sh --serve --port 8790
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

export BORESIGHT_OFFLINE=1
DB_PATH="$REPO_ROOT/data/boresight.db"
SERVE=0
FULL_CHECK=0
HOST="${BORESIGHT_HOST:-127.0.0.1}"
PORT="${BORESIGHT_PORT:-8787}"
LORA_PATH=""

usage() {
  cat <<'EOF'
Usage: bootstrap.sh [OPTIONS]

Options:
  --db PATH        Override SQLite DB path (default: data/boresight.db)
  --full-check     Run full SHA-256 verification of the 1.86 GiB GGUF & ONNX weights
  --serve          Launch the 100% local Boresight Web UI & API server after checks pass
  --host ADDR      Bind host for --serve (default: 127.0.0.1)
  --port PORT      Bind port for --serve (default: 8787)
  --lora PATH      Optional ASMIE v0.4.0 .asml LoRA adapter path when using --serve
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --db)         DB_PATH="$2"; shift 2 ;;
    --full-check) FULL_CHECK=1; shift ;;
    --serve)      SERVE=1; shift ;;
    --host)       HOST="$2"; shift 2 ;;
    --port)       PORT="$2"; shift 2 ;;
    --lora)       LORA_PATH="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -x "$REPO_ROOT/.venv/Scripts/python.exe" ]]; then
  PY="$REPO_ROOT/.venv/Scripts/python.exe"
  CLI="$REPO_ROOT/.venv/Scripts/boresight.exe"
else
  PY="$REPO_ROOT/.venv/bin/python"
  CLI="$REPO_ROOT/.venv/bin/boresight"
fi

ok()   { printf "  [ OK ] %s\n" "$1"; }
warn() { printf "  [WARN] %s\n" "$1"; }
fail() { printf "  [FAIL] %s\n" "$1" >&2; }

echo "================================================================================"
echo "  BORESIGHT: Local Bare-Metal Bootstrapper (BORESIGHT_OFFLINE=1)"
echo "================================================================================"
echo "  Repo Root : $REPO_ROOT"
echo "  Database  : $DB_PATH"
echo ""

MISSING=0

echo "[1/4] Checking Local Runtime & Artifacts"
if [[ -x "$PY" ]]; then
  PY_VER="$("$PY" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
  ok "Python virtualenv: $PY (Python $PY_VER)"
else
  fail "Missing virtualenv Python at $PY"
  MISSING=$((MISSING + 1))
fi

if [[ -x "$CLI" ]]; then
  CLI_VER="$("$CLI" --version)"
  ok "Boresight CLI: $CLI ($CLI_VER)"
else
  fail "Missing Boresight CLI at $CLI"
  MISSING=$((MISSING + 1))
fi

ASMIE_LIB=""
if [[ -n "${BORESIGHT_ASMIE_LIB:-}" && -f "${BORESIGHT_ASMIE_LIB}" ]]; then
  ASMIE_LIB="${BORESIGHT_ASMIE_LIB}"
elif [[ -n "${ASMIE_LIB_PATH:-}" && -f "${ASMIE_LIB_PATH}" ]]; then
  ASMIE_LIB="${ASMIE_LIB_PATH}"
elif [[ -x "$PY" ]]; then
  ASMIE_LIB="$("$PY" -c '
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "backend"))
try:
    from boresight.config import _resolve_asmie_lib
    p = _resolve_asmie_lib(root)
    if p.exists():
        print(p)
except Exception:
    pass
' "$REPO_ROOT" 2>/dev/null || true)"
fi
if [[ -z "$ASMIE_LIB" ]]; then
  for cand in \
    "$REPO_ROOT/asmie/build/libasmie.so" \
    "$REPO_ROOT/asmie/build/libasmie.dylib" \
    "$REPO_ROOT/asmie/build/libasmie.dll" \
    "$REPO_ROOT/asmie/build/asmie.dll" \
    "$REPO_ROOT/asmie/build/Release/asmie.dll" \
    "$REPO_ROOT/asmie/build/native/libasmie.so" \
    "$REPO_ROOT/asmie/build/native/libasmie.dylib"; do
    if [[ -f "$cand" ]]; then
      ASMIE_LIB="$cand"
      break
    fi
  done
fi
if [[ -n "$ASMIE_LIB" ]]; then
  ok "ASMIE v0.4.0 native library: $ASMIE_LIB"
else
  fail "Missing ASMIE v0.4.0 shared library (libasmie.{so,dylib,dll}). Run 'make asmie'."
  MISSING=$((MISSING + 1))
fi

LLM_GGUF="$REPO_ROOT/data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf"
LLM_TOK="$REPO_ROOT/data/models/llm/qwen2.5-coder-3b-instruct.tokenizer.json"
EMB_ONNX="$REPO_ROOT/data/models/embedders/all-MiniLM-L6-v2/model_int8.onnx"
if [[ -f "$LLM_GGUF" && -f "$LLM_TOK" ]]; then
  LLM_SIZE="$(du -h "$LLM_GGUF" | awk '{print $1}')"
  ok "Local LLM GGUF + HF tokenizer: $(basename "$LLM_GGUF") ($LLM_SIZE)"
else
  fail "Missing local LLM GGUF or tokenizer under data/models/llm/"
  MISSING=$((MISSING + 1))
fi

if [[ -f "$EMB_ONNX" ]]; then
  EMB_SIZE="$(du -h "$EMB_ONNX" | awk '{print $1}')"
  ok "Offline ONNX INT8 embedder: all-MiniLM-L6-v2 ($EMB_SIZE)"
else
  fail "Missing ONNX INT8 embedder at $EMB_ONNX"
  MISSING=$((MISSING + 1))
fi

if [[ -f "$DB_PATH" ]]; then
  DB_SIZE="$(du -h "$DB_PATH" | awk '{print $1}')"
  ok "SQLite Knowledge Base: $DB_PATH ($DB_SIZE)"
else
  fail "Missing SQLite DB at $DB_PATH"
  MISSING=$((MISSING + 1))
fi

PACK_DIR="$REPO_ROOT/data/portable/latest"
if [[ -d "$PACK_DIR" && -f "$PACK_DIR/manifest.json" ]]; then
  PACK_TARGET="$("$PY" -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve().name)' "$PACK_DIR" 2>/dev/null || basename "$PACK_DIR")"
  ok "Portable Knowledge Pack: data/portable/latest -> $PACK_TARGET"
else
  warn "No portable pack found at data/portable/latest (optional; build with scripts/boresight_pipeline.py pack)"
fi

if [[ -f "$REPO_ROOT/frontend/dist/index.html" ]]; then
  ok "Offline Radial Atlas SPA: frontend/dist/index.html"
else
  warn "frontend/dist/index.html not built (API/CLI/SDK still work)"
fi

if [[ "$MISSING" -gt 0 ]]; then
  echo ""
  fail "$MISSING required artifact(s) missing. Aborting bootstrap."
  exit 1
fi

echo ""
echo "[2/4] Running Boresight Bare-Metal Doctor"
DOCTOR_FLAGS=(--db "$DB_PATH")
if [[ "$FULL_CHECK" -eq 0 ]]; then
  DOCTOR_FLAGS+=(--fast)
fi
"$CLI" doctor "${DOCTOR_FLAGS[@]}"

echo ""
echo "[3/4] Running Live Offline Hybrid Search Sanity Test"
"$CLI" search "SSRF AWS metadata 169.254 bypass" \
  --db "$DB_PATH" \
  --mode hybrid \
  --limit 5

echo ""
echo "[4/4] Quickstart Commands (100% Local & Offline)"
cat <<EOF
  • Start Radial Atlas Web UI + REST + OpenAI + HTTP MCP:
      BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host $HOST --port $PORT
      # Open http://$HOST:$PORT in your browser

  • Run 60-second Python SDK showcase (add --with-llm for ASMIE synthesis):
      .venv/bin/python examples/01_quickstart_bootstrap/quickstart.py

  • Prove 100% offline & portable pack SHA-256 integrity:
      ./examples/01_quickstart_bootstrap/verify_offline.sh

  • Search across all 11 lateral infosec sources from CLI:
      .venv/bin/boresight search "SSRF allowlist" --source OWASP-CheatSheets --limit 5
      .venv/bin/boresight search "kerberoasting" --source MITRE-ATTACK --limit 5
      .venv/bin/boresight search "webshell" --source SigmaHQ --limit 5

  • Run Stdio MCP Server for IDEs (Claude Code / Cursor / Zed):
      BORESIGHT_OFFLINE=1 .venv/bin/boresight mcp-stdio --readonly --db "$DB_PATH"
EOF

if [[ "$SERVE" -eq 1 ]]; then
  echo ""
  echo "Launching Boresight server on http://$HOST:$PORT (Ctrl+C to stop)..."
  SERVE_ARGS=(serve --host "$HOST" --port "$PORT" --db "$DB_PATH")
  if [[ -n "$LORA_PATH" ]]; then
    SERVE_ARGS+=(--lora "$LORA_PATH")
  fi
  exec "$CLI" "${SERVE_ARGS[@]}"
fi
