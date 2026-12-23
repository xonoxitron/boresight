#!/usr/bin/env bash
# Boresight MCP 1-Command Config Bootstrap & Live Stdio Handshake Verifier
#
# Resolves your actual Boresight checkout path, emits validated JSON configs
# for Claude Code, Claude Desktop, Cursor, Antigravity, Windsurf, Zed, or
# Streamable HTTP clients, and optionally runs a live Stdio MCP handshake.
#
# Usage:
#   ./bootstrap_mcp.sh                        # Print Claude Code / Cursor / generic Stdio snippet
#   ./bootstrap_mcp.sh --client zed           # Print Zed context_servers config
#   ./bootstrap_mcp.sh --client all --out-dir /tmp/boresight-mcp-configs
#   ./bootstrap_mcp.sh --test                 # Run live JSON-RPC 2.0 Stdio handshake
#   ./bootstrap_mcp.sh --client all --out-dir /tmp/boresight-mcp-configs --test

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CLIENT="claude-code"
OUT_DIR=""
RUN_TEST=0
WRITABLE=0
HTTP_URL="http://127.0.0.1:8787/api/mcp"

usage() {
  cat <<'EOF'
Usage: bootstrap_mcp.sh [OPTIONS]

Options:
  --repo DIR        Path to Boresight repo root (default: auto-detected)
  --client NAME     Target client: claude-code | claude-desktop | cursor |
                    antigravity | windsurf | zed | http | all (default: claude-code)
  --out-dir DIR     Write validated JSON config file(s) into DIR instead of stdout
  --writable        Omit --readonly so MCP tool receipts persist into SQLite
  --http-url URL    Streamable HTTP MCP URL (default: http://127.0.0.1:8787/api/mcp)
  --test            Spawn `boresight mcp-stdio --readonly` and verify live handshake
  -h, --help        Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      REPO_ROOT="$(cd "$2" && pwd)"
      shift 2
      ;;
    --client)
      CLIENT="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --writable)
      WRITABLE=1
      shift
      ;;
    --http-url)
      HTTP_URL="$2"
      shift 2
      ;;
    --test)
      RUN_TEST=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

BORESIGHT_BIN="${REPO_ROOT}/.venv/bin/boresight"
PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
DB_PATH="${REPO_ROOT}/data/boresight.db"

if [[ ! -x "${BORESIGHT_BIN}" ]]; then
  echo "[error] Boresight CLI not found or not executable at: ${BORESIGHT_BIN}" >&2
  exit 1
fi
if [[ ! -f "${DB_PATH}" ]]; then
  echo "[warn] SQLite corpus DB not found at: ${DB_PATH}" >&2
fi
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi

ARGS_JSON='["mcp-stdio", "--readonly"]'
if [[ "${WRITABLE}" -eq 1 ]]; then
  ARGS_JSON='["mcp-stdio"]'
fi

emit_config() {
  local target="$1"
  "${PYTHON_BIN}" - "${target}" "${BORESIGHT_BIN}" "${DB_PATH}" "${ARGS_JSON}" "${HTTP_URL}" <<'PY'
import json, sys

target, bin_path, db_path, args_json, http_url = sys.argv[1:6]
args = json.loads(args_json)
env = {"BORESIGHT_DB": db_path, "BORESIGHT_OFFLINE": "1"}

if target == "claude-code":
    cfg = {"mcpServers": {"boresight": {"type": "stdio", "command": bin_path, "args": args, "env": env}}}
elif target in ("claude-desktop", "cursor", "antigravity", "windsurf"):
    cfg = {"mcpServers": {"boresight": {"command": bin_path, "args": args, "env": env}}}
elif target == "zed":
    cfg = {
        "context_servers": {
            "boresight": {
                "source": "custom",
                "command": bin_path,
                "args": args,
                "env": env,
            }
        }
    }
elif target == "http":
    cfg = {
        "mcpServers": {
            "boresight-http": {
                "type": "http",
                "url": http_url,
                "headers": {
                    "Origin": http_url.rsplit("/api/mcp", 1)[0],
                },
            }
        }
    }
else:
    raise SystemExit(f"Unsupported client: {target}")

print(json.dumps(cfg, indent=2))
PY
}

validate_json_file() {
  local fpath="$1"
  "${PYTHON_BIN}" -m json.tool "${fpath}" >/dev/null
}

write_or_print() {
  local target="$1"
  local filename="$2"
  local payload
  payload="$(emit_config "${target}")"
  if [[ -n "${OUT_DIR}" ]]; then
    mkdir -p "${OUT_DIR}"
    local dest="${OUT_DIR}/${filename}"
    printf '%s\n' "${payload}" > "${dest}"
    validate_json_file "${dest}"
    echo "[ok] Wrote and validated ${dest}"
  else
    printf '%s\n' "${payload}"
  fi
}

case "${CLIENT}" in
  claude-code)    write_or_print "claude-code"    "claude_code_mcp.json" ;;
  claude-desktop) write_or_print "claude-desktop" "claude_desktop_config.json" ;;
  cursor)         write_or_print "cursor"         "cursor_mcp.json" ;;
  antigravity)    write_or_print "antigravity"    "antigravity_mcp.json" ;;
  windsurf)       write_or_print "windsurf"       "windsurf_mcp.json" ;;
  zed)            write_or_print "zed"            "zed_mcp.json" ;;
  http)           write_or_print "http"           "http_mcp.json" ;;
  all)
    if [[ -z "${OUT_DIR}" ]]; then
      echo "[error] --client all requires --out-dir DIR" >&2
      exit 2
    fi
    write_or_print "claude-code"    "claude_code_mcp.json"
    write_or_print "claude-desktop" "claude_desktop_config.json"
    write_or_print "cursor"         "cursor_mcp.json"
    write_or_print "antigravity"    "antigravity_mcp.json"
    write_or_print "windsurf"       "windsurf_mcp.json"
    write_or_print "zed"            "zed_mcp.json"
    write_or_print "http"           "http_mcp.json"
    ;;
  *)
    echo "[error] Unknown --client '${CLIENT}'" >&2
    exit 2
    ;;
esac

if [[ "${RUN_TEST}" -eq 1 ]]; then
  echo ""
  echo "==> Running live Stdio MCP handshake against ${BORESIGHT_BIN} mcp-stdio --readonly"
  "${PYTHON_BIN}" - "${BORESIGHT_BIN}" "${DB_PATH}" <<'PY'
import json
import os
import subprocess
import sys

bin_path, db_path = sys.argv[1], sys.argv[2]
env = {**os.environ, "BORESIGHT_DB": db_path, "BORESIGHT_OFFLINE": "1"}
proc = subprocess.Popen(
    [bin_path, "mcp-stdio", "--readonly"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    env=env,
)
assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

def rpc(payload):
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    if "id" not in payload:
        return None
    line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read()
        raise RuntimeError(f"MCP server closed stdout early. stderr={err}")
    return json.loads(line)

try:
    init = rpc({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "bootstrap_mcp.sh", "version": "1.0"},
        },
    })
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
    pong = rpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    tools = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    classes = rpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "boresight_list_classes", "arguments": {}},
    })
finally:
    proc.stdin.close()
    rc = proc.wait(timeout=15)

srv = init["result"]["serverInfo"]
n_tools = len(tools["result"]["tools"])
cls_data = classes["result"]["structuredContent"]
rcpt = cls_data.get("_receipt", {})
print(f"[PASS] Server: {srv['title']} v{srv['version']} (protocol {init['result']['protocolVersion']})")
print(f"[PASS] Ping: {pong['result']}")
print(f"[PASS] Tools advertised: {n_tools}")
print(f"[PASS] Corpus classes: {len(cls_data['classes'])} classes, {cls_data['total_reports']:,} reports, {cls_data['programs']} programs")
print(f"[PASS] HMAC receipt: {rcpt.get('receipt_id')} ({str(rcpt.get('receipt_hmac', ''))[:16]}...)")
if rc != 0:
    raise SystemExit(f"MCP stdio exited with code {rc}")
PY
fi
