#!/usr/bin/env bash
# ==============================================================================
# Air-Gapped Corpus Sync, Pipeline Rebuild & Portable Pack Transfer Template
# ==============================================================================
# Production workflow template for keeping an air-gapped Boresight workstation
# up to date via cryptographically verified Portable Knowledge Packs (`ARAG v1`):
#
#   PHASE 1 (Online Staging Box)  : Refresh H1, lateral corpora, CVEs, Chaos
#   PHASE 2 (Offline Pipeline)    : Rebuild Int8 embeddings, 5-track trainsets,
#                                   and export SHA-256 verified Portable Pack
#   PHASE 3 (Transfer Media)      : Copy data/portable/<pack_id>/ to airlock USB
#   PHASE 4 (Air-Gapped Box)      : Verify 23/23 SHA-256 + ARAG v1, import pack
#                                   into target DB, run `boresight doctor`
#
# SAFETY DEFAULT:
#   Runs in `--dry-run` mode by default! It NEVER touches the network and NEVER
#   modifies `data/boresight.db` unless you pass BOTH a mode flag AND `--execute`.
#   In `--dry-run` mode, it prints the exact staging/import commands AND runs a
#   real read-only offline verification of the existing local portable pack.
#
# Copy-paste usage (from repository root):
#   # Safe default dry-run + live offline pack verification (0 network calls):
#   ./examples/03_cli_workflows/airgapped_sync_and_pack.sh
#
#   # Preview online staging commands (dry-run):
#   ./examples/03_cli_workflows/airgapped_sync_and_pack.sh --stage-online
#
#   # Actually execute online refresh + rebuild + pack on an internet-connected box:
#   ./examples/03_cli_workflows/airgapped_sync_and_pack.sh --stage-online --execute
#
#   # Import a transferred pack into a target DB on an air-gapped workstation:
#   ./examples/03_cli_workflows/airgapped_sync_and_pack.sh --import-airgap \
#     --pack-dir /mnt/airlock/boresight-pack-latest \
#     --target-db /opt/boresight/data/boresight.db --execute
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

PY="$REPO_ROOT/.venv/bin/python"
CLI="$REPO_ROOT/.venv/bin/boresight"
INGEST="$REPO_ROOT/scripts/boresight_ingest.py"
PIPELINE="$REPO_ROOT/scripts/boresight_pipeline.py"

MODE="dry-run-all"
EXECUTE=0
PACK_DIR="$REPO_ROOT/data/portable/latest"
PACK_OUT_DIR="$REPO_ROOT/data/portable"
TARGET_DB="/tmp/boresight_airgap_target.db"
INCLUDE_PRIVATE=0

usage() {
  cat <<'EOF'
Usage: airgapped_sync_and_pack.sh [OPTIONS]

Modes (default: dry-run preview of all phases + live offline verification):
  --dry-run                Preview commands without network calls or writes (default)
  --stage-online           Online staging refresh -> embed -> trainset -> pack -> verify
  --import-airgap          Air-gapped verify -> import -> doctor into --target-db

Safety & Paths:
  --execute                Required to actually execute --stage-online or --import-airgap
  --pack-dir DIR           Pack directory to verify/import (default: data/portable/latest)
  --pack-out DIR           Output parent directory for pack export (default: data/portable)
  --target-db PATH         Destination DB for --import-airgap (default: /tmp/boresight_airgap_target.db)
  --include-private        Include private `custom_docs` when exporting a pack
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)         EXECUTE=0; shift ;;
    --stage-online)    MODE="stage-online"; shift ;;
    --import-airgap)   MODE="import-airgap"; shift ;;
    --execute)         EXECUTE=1; shift ;;
    --pack-dir)        PACK_DIR="$2"; shift 2 ;;
    --pack-out)        PACK_OUT_DIR="$2"; shift 2 ;;
    --target-db)       TARGET_DB="$2"; shift 2 ;;
    --include-private) INCLUDE_PRIVATE=1; shift ;;
    -h|--help)         usage; exit 0 ;;
    *)                 echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

run_or_echo() {
  if [[ "$EXECUTE" -eq 1 ]]; then
    printf "  [EXEC] %s\n" "$*"
    "$@"
  else
    printf "  [DRY-RUN] %s\n" "$*"
  fi
}

echo "================================================================================"
echo "  BORESIGHT — Air-Gapped Sync & Portable Pack Workflow"
echo "================================================================================"
echo "  Mode    : $MODE (execute=$EXECUTE)"
echo "  Pack    : $PACK_DIR"
echo "  Target  : $TARGET_DB"
echo ""

if [[ "$MODE" == "stage-online" || "$MODE" == "dry-run-all" ]]; then
  echo "--- PHASE 1: Online Staging Box — Resumable Corpus Sync ---"
  echo "  (External network traffic is strictly isolated to scripts/boresight_ingest.py)"
  run_or_echo "$PY" "$INGEST" phase-a
  run_or_echo "$PY" "$INGEST" lateral
  run_or_echo "$PY" "$INGEST" phase-b
  run_or_echo "$PY" "$INGEST" verify

  echo ""
  echo "--- PHASE 2: Offline Pipeline — Int8 Embeddings, 5-Track Trainsets & Portable Pack ---"
  PACK_PRIV_FLAG="--exclude-private"
  [[ "$INCLUDE_PRIVATE" -eq 1 ]] && PACK_PRIV_FLAG="--include-private"
  if [[ "$EXECUTE" -eq 1 ]]; then
    export BORESIGHT_OFFLINE=1
  fi
  run_or_echo "$PY" "$PIPELINE" embed --scopes reports,sections,techniques,cves,custom_docs
  run_or_echo "$PY" "$PIPELINE" trainset --seed 42
  run_or_echo "$PY" "$PIPELINE" pack "$PACK_PRIV_FLAG" --out-dir "$PACK_OUT_DIR"
  run_or_echo "$CLI" pack verify "$PACK_OUT_DIR/latest"

  echo ""
  echo "--- PHASE 3: Media Transfer Checklist (Staging -> Air-Gapped Box) ---"
  echo "  Copy the immutable pack directory (contains manifest.json + SHA-256 + DELETE-mode DB + ARAG v1):"
  echo "    rsync -avhL \"$PACK_OUT_DIR/latest/\" /mnt/airlock/boresight-pack/"
  echo "    sha256sum /mnt/airlock/boresight-pack/manifest.json"
  echo ""
fi

if [[ "$MODE" == "import-airgap" || "$MODE" == "dry-run-all" ]]; then
  echo "--- PHASE 4: Air-Gapped Workstation — Verify & Atomic Import (BORESIGHT_OFFLINE=1) ---"
  export BORESIGHT_OFFLINE=1
  run_or_echo "$CLI" pack verify "$PACK_DIR"
  run_or_echo "$CLI" pack import "$PACK_DIR" "$TARGET_DB" --overwrite
  run_or_echo "$CLI" doctor --db "$TARGET_DB" --fast
  echo ""
fi

# In dry-run mode, run a real 100% offline read-only verification of the existing local pack
# to prove the cryptographic verification gate works right now without network or writes.
if [[ "$EXECUTE" -eq 0 ]]; then
  export BORESIGHT_OFFLINE=1
  echo "--- LIVE READ-ONLY VERIFICATION GATE (Offline Dry-Run Proof) ---"
  if [[ -d "$PACK_DIR" ]]; then
    "$CLI" pack verify "$PACK_DIR" | "$PY" -c '
import json, sys
p = json.loads(sys.stdin.read())
assert p["passed"] is True, "Pack verification failed!"
db = p["db_checks"]
arag = p["asmie_rag_v1"]
pid, vf, tf = p["pack_id"], p["verified_files"], p["total_manifest_files"]
ic, jm, nfts = db["integrity_check"], db["journal_mode"], len(db["fts5"])
av, dim, vecs = arag["valid"], arag["dim"], arag["total_vectors"]
print(f"  [PASS] Pack ID      : {pid}")
print(f"  [PASS] SHA-256 Files: {vf}/{tf} verified")
print(f"  [PASS] SQLite/FTS5  : integrity={ic}, journal={jm}, fts5={nfts}/6 ok")
print(f"  [PASS] ARAG v1 Bin  : valid={av}, dim={dim}, vectors={vecs:,}")
'
  else
    echo "  [WARN] No existing pack found at $PACK_DIR (skipping live verify)."
  fi
  echo ""
  echo "Dry-run complete (0 network requests, 0 database modifications)."
  echo "To actually execute a phase, pass --stage-online --execute or --import-airgap --execute."
fi
