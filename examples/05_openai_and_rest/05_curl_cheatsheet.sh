#!/usr/bin/env bash
# Runnable `curl` cheatsheet for Boresight REST v1, Atlas, OpenAI-compatible & Streamable HTTP MCP APIs.
#
# Start Boresight first:
#   .venv/bin/boresight serve --host 127.0.0.1 --port 8787
#
# Usage:
#   ./examples/05_openai_and_rest/05_curl_cheatsheet.sh
#   ./examples/05_openai_and_rest/05_curl_cheatsheet.sh --base-url http://127.0.0.1:18787

set -euo pipefail

BASE_URL="${BORESIGHT_URL:-http://127.0.0.1:8787}"
API_TOKEN="${BORESIGHT_API_TOKEN:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-url)
      BASE_URL="$2"
      shift 2
      ;;
    --token)
      API_TOKEN="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--base-url http://127.0.0.1:8787] [--token SECRET]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

BASE_URL="${BASE_URL%/}"
AUTH_ARGS=()
if [[ -n "${API_TOKEN}" ]]; then
  AUTH_ARGS=(-H "Authorization: Bearer ${API_TOKEN}")
fi

PYTHON_BIN="python3"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -x "${SCRIPT_DIR}/../../.venv/bin/python" ]]; then
  PYTHON_BIN="${SCRIPT_DIR}/../../.venv/bin/python"
fi

pp_py() {
  local expr="$1"
  "${PYTHON_BIN}" -c "import json, sys; data = json.load(sys.stdin); print(json.dumps(${expr}, indent=2, ensure_ascii=False))"
}

banner() {
  printf '\n==============================================================================\n%s\n==============================================================================\n' "$1"
}

banner "1. GET /api/v1/system/health"
curl -fsS "${AUTH_ARGS[@]}" "${BASE_URL}/api/v1/system/health" \
  | pp_py '{k: data[k] for k in ("status", "product", "version", "offline_mode", "tools_count", "spa_built")} | {"sqlite_ok": data["sqlite"]["ok"], "asmie_avail": data["asmie"]["available"], "embedder": data["embeddings"]["embedder_name"], "embedder_dim": data["embeddings"]["dim"]}'

banner "2. GET /api/v1/ingest/status (11 Lateral Infosec Sources)"
curl -fsS "${AUTH_ARGS[@]}" "${BASE_URL}/api/v1/ingest/status" \
  | pp_py '{"reports_total": data["reports"]["total"], "with_body": data["reports"]["with_body"], "techniques_total": data["techniques"]["total"], "techniques_by_source": data["techniques_by_source"]}'

banner "3. GET /api/graph (Radial Atlas Summary)"
curl -fsS "${AUTH_ARGS[@]}" "${BASE_URL}/api/graph" \
  | pp_py '{"total_reports": data["total"], "with_body": data["withBody"], "programs": data["programs"], "total_bounty_usd": round(data["totalBounty"]), "top_5_classes": [{"id": c["id"], "name": c["name"], "count": c["count"]} for c in data["classes"][:5]]}'

banner "4. GET /api/payloads?source=MITRE-ATTACK"
curl -fsS "${AUTH_ARGS[@]}" "${BASE_URL}/api/payloads?source=MITRE-ATTACK" \
  | pp_py '{"source": data["source"], "total_topics": data["total_topics"], "total_passages": data["total_passages"], "sample_topics": data["topics"][:5]}'

banner "5. GET /api/v1/semantic_search (Source-Filtered OWASP-CheatSheets)"
curl -fsS "${AUTH_ARGS[@]}" \
  --get "${BASE_URL}/api/v1/semantic_search" \
  --data-urlencode "query=SSRF prevention allowlist egress filtering" \
  --data-urlencode "scope=techniques" \
  --data-urlencode "source=OWASP-CheatSheets" \
  --data-urlencode "mode=hybrid" \
  --data-urlencode "limit=3" \
  | pp_py '{"effective_mode": data["effective_mode"], "elapsed_ms": data["elapsed_ms"], "receipt_id": data["receipt"]["receipt_id"], "results": [{"source": r.get("source"), "title": r["title"], "rrf_score": round(r["rrf_score"], 4)} for r in data["results"]]}'

banner "6. GET /api/v1/similar/341876 (Cosine Nearest Neighbors + Duplicate/Bypass Graph)"
curl -fsS "${AUTH_ARGS[@]}" "${BASE_URL}/api/v1/similar/341876?limit=3" \
  | pp_py '{"report_id": data["report_id"], "title": data["title"], "method": data["method"], "neighbors": [{"id": n["id"], "title": n["title"], "sim": round(n["similarity"], 4) if n.get("similarity") is not None else None} for n in data["neighbors"]]}'

banner "7. POST /api/v1/plan_tests (Lift-Ranked Bug Classes for a Feature)"
curl -fsS "${AUTH_ARGS[@]}" -X POST "${BASE_URL}/api/v1/plan_tests" \
  -H "Content-Type: application/json" \
  -d '{"feature": "webhook URL configuration", "program": "Shopify", "limit": 3}' \
  | pp_py '{"feature": data["feature"], "total_reports": data["total_reports"], "classes": [{"vuln_class": c["vuln_class"], "reports": c["reports"], "share_pct": c["share"], "vs_usual": c["vs_usual"]} for c in data["classes"]]}'

banner "8. POST /api/v1/find_cves (Version-Aware CVE + KEV + EPSS + Nuclei)"
curl -fsS "${AUTH_ARGS[@]}" -X POST "${BASE_URL}/api/v1/find_cves" \
  -H "Content-Type: application/json" \
  -d '{"technologies": ["apache 2.4.49", "grafana 8.3.0"], "limit": 2}' \
  | pp_py '[{"technology": g["technology"], "found": g["found"], "cves": [{"id": c["id"], "severity": c["severity"], "kev": c["exploited_in_the_wild"], "run": c["run"]} for c in g["cves"]]} for g in data["results"]]'

banner "9. GET /v1/models (OpenAI-Compatible Model Registry)"
curl -fsS "${AUTH_ARGS[@]}" "${BASE_URL}/v1/models" \
  | pp_py '{"object": data["object"], "models": [m["id"] for m in data["data"]]}'

banner "10. POST /v1/embeddings (OpenAI-Compatible 384d ONNX INT8 Embeddings)"
curl -fsS "${AUTH_ARGS[@]}" -X POST "${BASE_URL}/v1/embeddings" \
  -H "Content-Type: application/json" \
  -d '{"model": "all-MiniLM-L6-v2", "input": ["OAuth redirect_uri parser differential leading to token theft"]}' \
  | pp_py '{"model": data["model"], "count": len(data["data"]), "dim": len(data["data"][0]["embedding"]), "first_5_dims": [round(x, 5) for x in data["data"][0]["embedding"][:5]]}'

banner "11. POST /api/mcp (Streamable HTTP MCP JSON-RPC 2.0)"
curl -fsS "${AUTH_ARGS[@]}" -X POST "${BASE_URL}/api/mcp" \
  -H "Content-Type: application/json" \
  -H "Origin: ${BASE_URL}" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boresight_find_payloads","arguments":{"need":"sudo shell escape","source":"GTFOBins","limit":2}}}' \
  | pp_py '{"jsonrpc": data["jsonrpc"], "isError": data["result"]["isError"], "receipt": data["result"]["structuredContent"]["_receipt"]["receipt_id"], "hits": [{"source": r["source"], "topic": r["topic"], "section": r["section"]} for r in data["result"]["structuredContent"]["results"]]}'

printf '\n[OK] All 11 curl recipes passed against %s\n' "${BASE_URL}"
