#!/usr/bin/env bash
# Boresight MCP 1-Command Config Bootstrap & Live Stdio Handshake Verifier
#
# Resolves your actual Boresight checkout path (Linux, macOS, or Windows), emits
# validated configs for Claude Code, Claude Desktop, Cursor, Antigravity,
# Windsurf, Zed, Codex CLI (TOML), VS Code, Hermes, or Streamable HTTP clients,
# and optionally runs a live Stdio MCP verification asserting all 20 tools +
# all 5 `boresight://*` MCP resources.
#
# Usage:
#   ./bootstrap_mcp.sh                        # Print Claude Code Stdio snippet
#   ./bootstrap_mcp.sh --client codex         # Print Codex CLI TOML snippet
#   ./bootstrap_mcp.sh --client vscode        # Print VS Code .vscode/mcp.json snippet
#   ./bootstrap_mcp.sh --client hermes        # Print Hermes MCP JSON snippet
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
                    antigravity | windsurf | zed | codex | vscode | hermes |
                    http | all (default: claude-code)
  --out-dir DIR     Write validated config file(s) into DIR instead of stdout
  --writable        Omit --readonly so MCP tool receipts persist into SQLite
  --http-url URL    Streamable HTTP MCP URL (default: http://127.0.0.1:8787/api/mcp)
  --test            Spawn `boresight mcp-stdio --readonly` and assert all 20 tools + 5 resources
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

# Support both POSIX (.venv/bin/boresight) and Windows (.venv/Scripts/boresight.exe)
if [[ -f "${REPO_ROOT}/.venv/Scripts/boresight.exe" ]]; then
  BORESIGHT_BIN="${REPO_ROOT}/.venv/Scripts/boresight.exe"
  PYTHON_BIN="${REPO_ROOT}/.venv/Scripts/python.exe"
else
  BORESIGHT_BIN="${REPO_ROOT}/.venv/bin/boresight"
  PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
fi
DB_PATH="${REPO_ROOT}/data/boresight.db"

if [[ ! -x "${BORESIGHT_BIN}" && ! -f "${BORESIGHT_BIN}" ]]; then
  echo "[error] Boresight CLI not found at: ${BORESIGHT_BIN}" >&2
  exit 1
fi
if [[ ! -f "${DB_PATH}" ]]; then
  echo "[warn] SQLite corpus DB not found at: ${DB_PATH}" >&2
fi
if [[ ! -x "${PYTHON_BIN}" && ! -f "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="$(command -v python3 || command -v python)"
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

if target == "codex":
    def _toml_str(s: str) -> str:
        return json.dumps(s)
    args_toml = ", ".join(_toml_str(a) for a in args)
    print("[mcp_servers.boresight]")
    print(f"command = {_toml_str(bin_path)}")
    print(f"args = [{args_toml}]")
    print("")
    print("[mcp_servers.boresight.env]")
    print(f"BORESIGHT_DB = {_toml_str(db_path)}")
    print('BORESIGHT_OFFLINE = "1"')
    raise SystemExit(0)

if target == "claude-code":
    cfg = {"mcpServers": {"boresight": {"type": "stdio", "command": bin_path, "args": args, "env": env}}}
elif target in ("claude-desktop", "cursor", "antigravity", "windsurf", "hermes"):
    cfg = {"mcpServers": {"boresight": {"command": bin_path, "args": args, "env": env}}}
elif target == "vscode":
    cfg = {
        "servers": {
            "boresight": {
                "type": "stdio",
                "command": bin_path,
                "args": args,
                "env": env,
            }
        }
    }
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

validate_config_file() {
  local fpath="$1"
  if [[ "${fpath}" == *.toml ]]; then
    "${PYTHON_BIN}" -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "${fpath}"
  else
    "${PYTHON_BIN}" -m json.tool "${fpath}" >/dev/null
  fi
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
    validate_config_file "${dest}"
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
  codex)          write_or_print "codex"          "codex_mcp.toml" ;;
  vscode)         write_or_print "vscode"         "vscode_mcp.json" ;;
  hermes)         write_or_print "hermes"         "hermes_mcp.json" ;;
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
    write_or_print "codex"          "codex_mcp.toml"
    write_or_print "vscode"         "vscode_mcp.json"
    write_or_print "hermes"         "hermes_mcp.json"
    write_or_print "http"           "http_mcp.json"
    ;;
  *)
    echo "[error] Unknown --client '${CLIENT}'" >&2
    exit 2
    ;;
esac

if [[ "${RUN_TEST}" -eq 1 ]]; then
  echo ""
  echo "==> Running live Stdio MCP handshake & 20-tool + 5-resource audit against ${BORESIGHT_BIN}"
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
    resp = json.loads(line)
    if "error" in resp:
        raise RuntimeError(f"MCP error {resp['error']['code']}: {resp['error']['message']}")
    return resp

try:
    init = rpc({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "bootstrap_mcp.sh", "version": "1.0"},
        },
    })
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
    pong = rpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    tools_resp = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    res_list = rpc({"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
    res_tpls = rpc({"jsonrpc": "2.0", "id": 5, "method": "resources/templates/list"})

    # Read all 5 MCP resource endpoints (2 static + 3 templates)
    sample_uris = [
        "boresight://stats",
        "boresight://classes",
        "boresight://report/341876",
        "boresight://cve/CVE-2021-41773",
        "boresight://program/Shopify",
    ]
    res_reads = {}
    for idx, uri in enumerate(sample_uris, start=10):
        r = rpc({"jsonrpc": "2.0", "id": idx, "method": "resources/read", "params": {"uri": uri}})
        contents = r["result"]["contents"]
        assert contents and contents[0].get("text"), f"Empty MCP resource for {uri}"
        res_reads[uri] = len(contents[0]["text"])

    classes = rpc({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {"name": "boresight_list_classes", "arguments": {}},
    })
finally:
    proc.stdin.close()
    rc = proc.wait(timeout=15)

srv = init["result"]["serverInfo"]
tools = tools_resp["result"]["tools"]
tool_names = {t["name"] for t in tools}
expected_tools = {
    "boresight_list_classes",
    "boresight_search_reports",
    "boresight_get_report",
    "boresight_get_testing_playbook",
    "boresight_get_program_history",
    "boresight_find_bypasses",
    "boresight_find_payloads",
    "boresight_plan_tests",
    "boresight_find_cves",
    "boresight_get_attack_surface",
    "boresight_get_cve",
    "boresight_semantic_search",
    "boresight_similar_reports",
    "boresight_search_custom_docs",
    "boresight_hunt_target",
    "boresight_enrich_findings",
    "boresight_profile_target",
    "boresight_correlate_attack_chain",
    "boresight_sync_status",
    "boresight_export_metamorph_seed",
}
missing_tools = sorted(expected_tools - tool_names)
assert not missing_tools, f"Missing expected MCP tools: {missing_tools}"
assert len(tools) == 20, f"Expected 20 MCP tools, got {len(tools)}"

n_output_schema = sum(1 for t in tools if isinstance(t.get("outputSchema"), dict))
static_r = res_list["result"]["resources"]
tpl_r = res_tpls["result"]["resourceTemplates"]
assert len(static_r) == 2 and len(tpl_r) == 3, (
    f"Expected 2 static + 3 template resources, got {len(static_r)} + {len(tpl_r)}"
)

cls_data = classes["result"]["structuredContent"]
rcpt = cls_data.get("_receipt", {})
print(f"[PASS] Server: {srv['title']} v{srv['version']} (protocol {init['result']['protocolVersion']})")
print(f"[PASS] Ping: {pong['result']}")
print(f"[PASS] Tools advertised: {len(tools)}/20 (outputSchema declared: {n_output_schema}/20)")
print(f"[PASS] MCP Resources verified: {len(static_r)} static + {len(tpl_r)} templates = 5/5 readable")
for uri, sz in res_reads.items():
    print(f"       - {uri} ({sz:,} chars)")
print(f"[PASS] Corpus classes: {len(cls_data['classes'])} classes, {cls_data['total_reports']:,} reports, {cls_data['programs']} programs")
print(f"[PASS] HMAC receipt: {rcpt.get('receipt_id')} ({str(rcpt.get('receipt_hmac', ''))[:16]}...)")
if rc != 0:
    raise SystemExit(f"MCP stdio exited with code {rc}")
PY
fi
