#!/usr/bin/env bash
# ==============================================================================
# Boresight 1-Command Offline Examples Smoke Runner (Tracks 01_ through 10_)
# ==============================================================================
# Runs all fast deterministic/offline examples across `examples/01_`..`10_`,
# including C99 (`c_arag_vector_search.c`), Go (`go_arag_reader.go`), Rust
# (`03_rust_arag_reader`), Node 25 (`node_sqlite_and_vectors.mjs`), Python SDK
# (`02_python_sdk/`), CLI workflows (`03_cli_workflows/`, `boresight hunt`,
# `boresight enrich`), Stdio MCP (`04_mcp_clients/`), Agent Framework adapters
# (`06_agent_frameworks/`), 60K Trainset audit (`08_trainset_and_lora/`), ONNX
# INT8 embedder comparison (`09_bare_metal_asmie/03_swap_onnx_embedders.py`),
# retrieval benchmark (`scripts/eval_retrieval.py --quick`), and Broad
# Compatibility bridges (`10_broad_compatibility/`).
#
# Guarantees:
#   - Forces `BORESIGHT_OFFLINE=1` and unsets HTTP proxy vars
#   - Leaves `data/boresight.db` completely untouched (verified by size + mtime)
#   - Builds C99 binary & temporary outputs inside `/tmp/boresight-smoke-*` and
#     cleans them automatically via `trap`
#   - Prints a pass/fail scorecard with per-step timings and exits non-zero on
#     ANY failure
#
# Usage:
#   bash examples/run_all_smoke.sh                  # Fast offline suite (~60-90s)
#   bash examples/run_all_smoke.sh --with-server    # + isolated localhost HTTP MCP/OpenAI/Ollama/Anthropic/REST
#   bash examples/run_all_smoke.sh --with-llm       # + live ASMIE v0.4.0 Qwen2.5-Coder-3B runs
#   bash examples/run_all_smoke.sh --all            # Offline + server + live ASMIE
#   bash examples/run_all_smoke.sh --verbose        # Stream full command output
# ==============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || exit 1

export BORESIGHT_OFFLINE=1
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy || true

PY="$REPO_ROOT/.venv/bin/python"
CLI="$REPO_ROOT/.venv/bin/boresight"
DB_PATH="$REPO_ROOT/data/boresight.db"
ARAG_BIN="$REPO_ROOT/data/portable/latest/vectors/asmie_rag_v1.bin"

WITH_SERVER=0
WITH_LLM=0
VERBOSE=0
SERVER_PORT="${BORESIGHT_SMOKE_PORT:-18791}"

usage() {
  cat <<'EOF'
Usage: bash examples/run_all_smoke.sh [OPTIONS]

Options:
  --with-server    Start a temporary isolated localhost server (on /tmp DB copy)
                   and run HTTP MCP + Resources, OpenAI /v1/embeddings, Ollama
                   /api/*, Anthropic /v1/messages, v0.3.0 tool calling &
                   /api/v1/{hunt,enrich}, and curl cheatsheet
  --with-llm       Run live bare-metal ASMIE v0.4.0 Qwen2.5-Coder-3B examples
                   (LoRA hot-swap, ASPX cache, JSON/ENUM FSM, ReAct, Ask/Triage)
  --all            Enable both --with-server and --with-llm
  --port PORT      Port for temporary --with-server instance (default: 18791)
  --verbose        Print full command stdout/stderr instead of compact summary
  -h, --help       Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-server) WITH_SERVER=1; shift ;;
    --with-llm)    WITH_LLM=1; shift ;;
    --all)         WITH_SERVER=1; WITH_LLM=1; shift ;;
    --port)        SERVER_PORT="$2"; shift 2 ;;
    --verbose)     VERBOSE=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! -x "$PY" || ! -x "$CLI" ]]; then
  echo "[FAIL] Missing Python virtualenv at $PY / $CLI. Run 'make setup' first." >&2
  exit 1
fi
if [[ ! -f "$DB_PATH" ]]; then
  echo "[FAIL] Missing SQLite database at $DB_PATH." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/boresight-smoke-XXXXXX)"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

file_stat() {
  "$PY" -c 'import os, sys; st = os.stat(sys.argv[1]); print(f"{st.st_size}:{int(st.st_mtime)}")' "$1"
}

DB_STAT_BEFORE="$(file_stat "$DB_PATH")"

PASS_COUNT=0
FAIL_COUNT=0
declare -a SCORE_NAMES=()
declare -a SCORE_STATUS=()
declare -a SCORE_ELAPSED=()

now_ms() {
  "$PY" -c 'import time; print(int(time.time() * 1000))'
}

run_step() {
  local name="$1"
  local expected_rc="$2"
  shift 2

  local log_file="$TMP_DIR/step_${#SCORE_NAMES[@]}.log"
  local t0 t1 dt_ms dt_sec rc
  t0="$(now_ms)"

  if [[ "$VERBOSE" -eq 1 ]]; then
    echo ""
    echo ">>> [RUN] $name"
    "$@" 2>&1 | tee "$log_file"
    rc="${PIPESTATUS[0]}"
  else
    "$@" >"$log_file" 2>&1
    rc=$?
  fi

  t1="$(now_ms)"
  dt_ms=$((t1 - t0))
  dt_sec="$(awk "BEGIN { printf \"%.2f\", $dt_ms / 1000.0 }")"

  SCORE_NAMES+=("$name")
  SCORE_ELAPSED+=("${dt_sec}s")

  if [[ "$rc" -eq "$expected_rc" ]]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    SCORE_STATUS+=("PASS")
    printf "  [PASS] %-56s (%6ss)\n" "$name" "$dt_sec"
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    SCORE_STATUS+=("FAIL(rc=$rc,exp=$expected_rc)")
    printf "  [FAIL] %-56s (%6ss) rc=%d expected=%d\n" "$name" "$dt_sec" "$rc" "$expected_rc" >&2
    if [[ "$VERBOSE" -eq 0 ]]; then
      echo "         --- Last 25 lines of output ---" >&2
      tail -n 25 "$log_file" | sed 's/^/         | /' >&2
    fi
  fi
}

echo "================================================================================"
echo "  BORESIGHT: Offline Examples Smoke Runner (Tracks 01_ through 10_)"
echo "================================================================================"
echo "  Repo Root    : $REPO_ROOT"
echo "  Database     : $DB_PATH (readonly / isolated temp copies)"
echo "  Temp Scratch : $TMP_DIR"
echo "  Flags        : BORESIGHT_OFFLINE=1 with_server=$WITH_SERVER with_llm=$WITH_LLM"
echo "================================================================================"

TOTAL_T0="$(now_ms)"

# --- Track 01: Quickstart & Offline Proof ---
echo ""
echo "[Track 01] Quickstart, Bootstrap & Air-Gap Proof"
run_step "01/bootstrap.sh" 0 bash examples/01_quickstart_bootstrap/bootstrap.sh
run_step "01/verify_offline.sh" 0 bash examples/01_quickstart_bootstrap/verify_offline.sh
run_step "01/quickstart.py" 0 "$PY" examples/01_quickstart_bootstrap/quickstart.py

# --- Track 02: In-Process Python SDK (Zero Server) ---
echo ""
echo "[Track 02] In-Process Python SDK (BoresightKB)"
run_step "02/01_bug_bounty_recon.py" 0 "$PY" examples/02_python_sdk/01_bug_bounty_recon.py --program Shopify
run_step "02/02_hybrid_semantic_search.py" 0 "$PY" examples/02_python_sdk/02_hybrid_semantic_search.py
run_step "02/03_similar_reports_and_chains.py" 0 "$PY" examples/02_python_sdk/03_similar_reports_and_chains.py --report-id 341876
run_step "02/04_defense_bypass_and_payloads.py" 0 "$PY" examples/02_python_sdk/04_defense_bypass_and_payloads.py
run_step "02/05_cve_stack_audit.py" 0 "$PY" examples/02_python_sdk/05_cve_stack_audit.py
run_step "02/06_purple_team_remediation.py" 0 "$PY" examples/02_python_sdk/06_purple_team_remediation.py
run_step "02/07_private_pentest_notes.py" 0 "$PY" examples/02_python_sdk/07_private_pentest_notes.py
run_step "02/08_ci_security_gate.py (audit + JSON/SARIF)" 0 "$PY" examples/02_python_sdk/08_ci_security_gate.py \
  --json-out "$TMP_DIR/ci_gate.json" --sarif-out "$TMP_DIR/ci_gate.sarif"
run_step "02/08_ci_security_gate.py (--fail-on kev -> rc=2)" 2 "$PY" examples/02_python_sdk/08_ci_security_gate.py --fail-on kev

# --- Track 03: Composable CLI & Shell Pipelines ---
echo ""
echo "[Track 03] CLI & Shell Automation Workflows (incl. v0.3.0 hunt & enrich)"
run_step "03/bug_bounty_hunt.sh" 0 bash examples/03_cli_workflows/bug_bounty_hunt.sh \
  --program Shopify --out "$TMP_DIR/hunt_dossier.md"
run_step "03/purple_team_brief.sh" 0 bash examples/03_cli_workflows/purple_team_brief.sh \
  --topic "SSRF cloud metadata bypass" --out "$TMP_DIR/purple_brief.md"
run_step "03/shell_pipelines_jq.sh" 0 bash examples/03_cli_workflows/shell_pipelines_jq.sh
run_step "03/airgapped_sync_and_pack.sh (--dry-run)" 0 bash examples/03_cli_workflows/airgapped_sync_and_pack.sh
run_step "03/CLI boresight hunt Shopify (json dossier)" 0 "$CLI" hunt Shopify \
  --db "$DB_PATH" --focus "webhook SSRF" --tech "apache 2.4.49" --limit 4 \
  --format json --out "$TMP_DIR/cli_hunt.json"
printf '%s\n' '{"template-id":"CVE-2021-41773","matched-at":"https://edge.local/cgi-bin/.%2e/etc/passwd","info":{"name":"Apache 2.4.49 Path Traversal","severity":"critical","classification":{"cve-id":["CVE-2021-41773"],"cwe-id":["CWE-22"]}}}' >"$TMP_DIR/sample_nuclei.jsonl"
run_step "03/CLI boresight enrich (Nuclei -> md/json/sarif)" 0 "$CLI" enrich "$TMP_DIR/sample_nuclei.jsonl" \
  --db "$DB_PATH" --md-out "$TMP_DIR/cli_enrich.md" --json-out "$TMP_DIR/cli_enrich.json" --sarif-out "$TMP_DIR/cli_enrich.sarif"
run_step "03/CLI boresight enrich (--fail-on kev -> rc=2)" 2 "$CLI" enrich "$TMP_DIR/sample_nuclei.jsonl" \
  --db "$DB_PATH" --fail-on kev

# --- Track 04: MCP Configs & Stdio Client ---
echo ""
echo "[Track 04] MCP Client Configs & Live Stdio Handshake"
run_step "04/validate IDE MCP JSON configs" 0 "$PY" -c '
import glob, json
files = sorted(glob.glob("examples/04_mcp_clients/*.json"))
assert len(files) >= 6, f"expected >=6 MCP JSON files, found {len(files)}"
for f in files:
    with open(f, "r", encoding="utf-8") as fh:
        json.load(fh)
print(f"Validated {len(files)} MCP JSON configs")
'
run_step "04/bootstrap_mcp.sh (--client all --test)" 0 bash examples/04_mcp_clients/bootstrap_mcp.sh \
  --client all --out-dir "$TMP_DIR/mcp-configs" --test
run_step "04/stdio_mcp_client.py" 0 "$PY" examples/04_mcp_clients/stdio_mcp_client.py

# --- Track 06: Agent Frameworks (Deterministic Offline) ---
echo ""
echo "[Track 06] Agent Frameworks & Purple-Team Tabletop"
run_step "06/01_custom_asmie_react_agent.py (--dry-run)" 0 "$PY" examples/06_agent_frameworks/01_custom_asmie_react_agent.py --dry-run
run_step "06/02_framework_tool_adapters.py" 0 "$PY" examples/06_agent_frameworks/02_framework_tool_adapters.py
run_step "06/03_red_blue_tabletop.py" 0 "$PY" examples/06_agent_frameworks/03_red_blue_tabletop.py

# --- Track 07: 360-Degree Portable Pack & Polyglot ARAG v1 (C99 / Go / Node 25) ---
echo ""
echo "[Track 07] 360-Degree Portable Pack (C99, Go, Node 25, Python, Air-Gap)"
# shellcheck disable=SC2016
run_step "07/c_arag_vector_search.c (gcc -O3 -std=c99 + run)" 0 bash -c '
set -euo pipefail
gcc -O3 -std=c99 -Wall -Wextra -o "$1" examples/07_portable_360_embed/c_arag_vector_search.c -lm
"$1" "$2" reports 341876 8 50
' _ "$TMP_DIR/c_arag_vector_search" "$ARAG_BIN"
run_step "07/go_arag_reader.go (go run)" 0 go run examples/07_portable_360_embed/go_arag_reader.go
run_step "07/node_sqlite_and_vectors.mjs (node 25)" 0 node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs
run_step "07/corpus_analytics.py" 0 "$PY" examples/07_portable_360_embed/corpus_analytics.py --out-json "$TMP_DIR/analytics.json"
run_step "07/pack_airgap_transfer.sh" 0 bash examples/07_portable_360_embed/pack_airgap_transfer.sh

# --- Track 08: 60K ML Trainset Audit & Config Bootstrap ---
echo ""
echo "[Track 08] 5-Track 60K ML Trainset & Embedder Audit"
run_step "08/01_inspect_and_audit_trainset.py" 0 "$PY" examples/08_trainset_and_lora/01_inspect_and_audit_trainset.py
run_step "08/02_prepare_training_configs.py" 0 "$PY" examples/08_trainset_and_lora/02_prepare_training_configs.py --out-dir "$TMP_DIR/train-bootstrap"
run_step "08/03_finetune_embedder_recipe.py (--validate-data)" 0 "$PY" examples/08_trainset_and_lora/03_finetune_embedder_recipe.py --validate-data

# --- Track 09: Offline ONNX Embedder Comparison & Retrieval Eval ---
echo ""
echo "[Track 09] Bare-Metal ASMIE, Offline ONNX Embedders & Retrieval Benchmark"
run_step "09/03_swap_onnx_embedders.py" 0 "$PY" examples/09_bare_metal_asmie/03_swap_onnx_embedders.py
run_step "scripts/eval_retrieval.py (--quick)" 0 "$PY" scripts/eval_retrieval.py --quick --db "$DB_PATH" --json-out "$TMP_DIR/eval_quick.json"

# --- Track 10: Broad Ecosystem Compatibility & Native Rust ARAG v1 ---
echo ""
echo "[Track 10] Broad Ecosystem Compatibility (Rust ARAG v1, Scanner & Ecosystem Bridges, Docker/CI)"
if command -v cargo >/dev/null 2>&1; then
  run_step "10/03_rust_arag_reader (cargo --release --offline)" 0 cargo run --release --offline \
    --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml \
    --target-dir "$TMP_DIR/rust-arag" \
    -- --arag "$ARAG_BIN" --scope reports --query-id 341876 --top-k 8 --iters 50
else
  echo "  [SKIP] 10/03_rust_arag_reader (cargo not found in PATH)"
fi
run_step "10/04_burp_nuclei_sarif_bridge.py" 0 "$PY" examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py \
  --md-out "$TMP_DIR/scanner_triage.md" --json-out "$TMP_DIR/scanner_triage.json"
run_step "10/05_xonoxitron_ecosystem_bridge.py" 0 "$PY" examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py \
  --out-dir "$TMP_DIR/ecosystem-export"
run_step "10/06_docker_and_ci_quickstart.sh" 0 bash examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh

# --- Optional: Isolated Localhost Server Suite (--with-server) ---
if [[ "$WITH_SERVER" -eq 1 ]]; then
  echo ""
  echo "[Optional --with-server] Starting Isolated Localhost Server on 127.0.0.1:$SERVER_PORT"
  SERVER_DB="$TMP_DIR/server_boresight.db"
  "$PY" -c '
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
dst.close()
src.close()
' "$DB_PATH" "$SERVER_DB"

  "$CLI" serve --host 127.0.0.1 --port "$SERVER_PORT" --db "$SERVER_DB" --log-level warning >"$TMP_DIR/server.log" 2>&1 &
  SERVER_PID=$!

  READY=0
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:$SERVER_PORT/api/v1/system/health" >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 0.5
  done

  if [[ "$READY" -eq 1 ]]; then
    BASE_URL="http://127.0.0.1:$SERVER_PORT"
    run_step "04/http_mcp_client.py (--with-server)" 0 "$PY" examples/04_mcp_clients/http_mcp_client.py --base-url "$BASE_URL"
    run_step "05/02_openai_embeddings.py (--with-server)" 0 "$PY" examples/05_openai_and_rest/02_openai_embeddings.py --base-url "$BASE_URL"
    run_step "05/05_curl_cheatsheet.sh (--with-server)" 0 bash examples/05_openai_and_rest/05_curl_cheatsheet.sh --base-url "$BASE_URL"
    run_step "10/01_ollama_compat_client.py --fast (--with-server)" 0 "$PY" examples/10_broad_compatibility/01_ollama_compat_client.py --fast --base-url "$BASE_URL"
    run_step "10/02_anthropic_messages_client.py --fast (--with-server)" 0 "$PY" examples/10_broad_compatibility/02_anthropic_messages_client.py --fast --base-url "$BASE_URL"
    run_step "10/07_tool_calling_and_mcp_resources.py --fast" 0 "$PY" examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py --fast --base-url "$BASE_URL"

    if [[ "$WITH_LLM" -eq 1 ]]; then
      run_step "05/01_openai_chat_and_rag.py (--with-server --with-llm)" 0 "$PY" examples/05_openai_and_rest/01_openai_chat_and_rag.py \
        --base-url "$BASE_URL" --model qwen2.5-coder-3b-instruct --max-tokens 48
      run_step "05/03_local_ask_and_react_agent.py (--with-server --with-llm)" 0 "$PY" examples/05_openai_and_rest/03_local_ask_and_react_agent.py \
        --base-url "$BASE_URL" --mode both --max-steps 1 --max-tokens 64 --program Shopify --cleanup
      run_step "05/04_prereport_triage.py (--with-server --with-llm)" 0 "$PY" examples/05_openai_and_rest/04_prereport_triage.py \
        --base-url "$BASE_URL" --program Shopify --weakness SSRF --severity high
    fi
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    SCORE_NAMES+=("server startup (127.0.0.1:$SERVER_PORT)")
    SCORE_STATUS+=("FAIL")
    SCORE_ELAPSED+=("30.00s")
    echo "  [FAIL] Temporary Boresight server failed to become healthy on 127.0.0.1:$SERVER_PORT" >&2
    tail -n 25 "$TMP_DIR/server.log" | sed 's/^/         | /' >&2
  fi
fi

# --- Optional: Live Bare-Metal ASMIE v0.4.0 LLM Suite (--with-llm) ---
if [[ "$WITH_LLM" -eq 1 ]]; then
  echo ""
  echo "[Optional --with-llm] Live Bare-Metal ASMIE v0.4.0 Qwen2.5-Coder-3B Examples"
  run_step "01/quickstart.py (--with-llm)" 0 "$PY" examples/01_quickstart_bootstrap/quickstart.py --with-llm --max-tokens 64
  run_step "06/01_custom_asmie_react_agent.py (live ASMIE)" 0 "$PY" examples/06_agent_frameworks/01_custom_asmie_react_agent.py --max-steps 1 --max-tokens 64
  run_step "08/04_asmie_lora_hotswap_demo.py" 0 "$PY" examples/08_trainset_and_lora/04_asmie_lora_hotswap_demo.py
  run_step "09/01_direct_asmie_and_aspx_cache.py" 0 "$PY" examples/09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py
  run_step "09/02_constrained_json_and_enum.py" 0 "$PY" examples/09_bare_metal_asmie/02_constrained_json_and_enum.py
fi

# --- Integrity Gate: Verify data/boresight.db Was Untouched ---
DB_STAT_AFTER="$(file_stat "$DB_PATH")"
if [[ "$DB_STAT_BEFORE" == "$DB_STAT_AFTER" ]]; then
  PASS_COUNT=$((PASS_COUNT + 1))
  SCORE_NAMES+=("integrity: data/boresight.db untouched")
  SCORE_STATUS+=("PASS")
  SCORE_ELAPSED+=("0.00s")
else
  FAIL_COUNT=$((FAIL_COUNT + 1))
  SCORE_NAMES+=("integrity: data/boresight.db modified!")
  SCORE_STATUS+=("FAIL")
  SCORE_ELAPSED+=("0.00s")
  echo "  [FAIL] data/boresight.db changed during smoke run ($DB_STAT_BEFORE -> $DB_STAT_AFTER)" >&2
fi

TOTAL_T1="$(now_ms)"
TOTAL_SEC="$(awk "BEGIN { printf \"%.2f\", ($TOTAL_T1 - $TOTAL_T0) / 1000.0 }")"
TOTAL_CHECKS=$((PASS_COUNT + FAIL_COUNT))

echo ""
echo "================================================================================"
echo "  BORESIGHT EXAMPLES SMOKE SCORECARD"
echo "================================================================================"
printf "  %-4s %-56s %-10s %8s\n" "#" "Example / Gate" "Status" "Time"
echo "  ------------------------------------------------------------------------------"
for i in "${!SCORE_NAMES[@]}"; do
  printf "  %2d.  %-56s %-10s %8s\n" "$((i + 1))" "${SCORE_NAMES[$i]}" "${SCORE_STATUS[$i]}" "${SCORE_ELAPSED[$i]}"
done
echo "  ------------------------------------------------------------------------------"
printf "  RESULT: %d / %d PASSED | %d FAILED | Total Wall Time: %ss\n" \
  "$PASS_COUNT" "$TOTAL_CHECKS" "$FAIL_COUNT" "$TOTAL_SEC"
echo "================================================================================"

[[ "$FAIL_COUNT" -eq 0 ]]
