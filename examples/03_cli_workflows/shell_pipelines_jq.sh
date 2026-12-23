#!/usr/bin/env bash
# ==============================================================================
# Composable JSON / JSONL Shell Pipelines with `jq` & `python3` (Boresight CLI)
# ==============================================================================
# Demonstrates five practical Unix automation recipes piping `.venv/bin/boresight`
# `--format json` and `--format jsonl` output into `jq` and `python3`:
#   1. High-bounty H1 reports -> CSV export (`--format jsonl` | `jq`)
#   2. Multi-source lateral hit breakdown (`--scope techniques --format json` | `jq`)
#   3. CISA KEV + EPSS CVE priority triage (`--scope cves --format jsonl` | `jq`)
#   4. Program bounty & severity aggregation from JSONL stream (`python3`)
#   5. Batch multi-query wordlist runner -> consolidated NDJSON file in `/tmp`
#
# Copy-paste usage (from repository root):
#   ./examples/03_cli_workflows/shell_pipelines_jq.sh
#   ./examples/03_cli_workflows/shell_pipelines_jq.sh --db data/boresight.db
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLI="$REPO_ROOT/.venv/bin/boresight"
PY="$REPO_ROOT/.venv/bin/python"

export BORESIGHT_OFFLINE=1
DB_PATH="$REPO_ROOT/data/boresight.db"
CSV_OUT="/tmp/boresight_high_bounty_ssrf.csv"
BATCH_OUT="/tmp/boresight_batch_queries.jsonl"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --db) DB_PATH="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: shell_pipelines_jq.sh [--db PATH]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

HAS_JQ=0
command -v jq >/dev/null 2>&1 && HAS_JQ=1

echo "================================================================================"
echo "  BORESIGHT CLI — Composable JSON/JSONL Shell Pipelines (jq=$HAS_JQ)"
echo "================================================================================"

# Pipeline 1: Filter paid SSRF reports from JSONL stream and emit CSV
echo ""
echo "[Pipeline 1] High-Bounty SSRF Reports -> CSV ($CSV_OUT)"
if [[ "$HAS_JQ" -eq 1 ]]; then
  {
    echo "report_id,program,severity,bounty_usd,rrf_score,title"
    "$CLI" search "SSRF internal metadata credentials" \
      --db "$DB_PATH" --scope reports --min-severity medium --limit 25 --format jsonl \
      | jq -r 'select((.bounty_usd // 0) >= 1000) | [.id, (.program // "unknown"), (.severity // "n/a"), .bounty_usd, .rrf_score, .title] | @csv'
  } > "$CSV_OUT"
else
  "$CLI" search "SSRF internal metadata credentials" \
    --db "$DB_PATH" --scope reports --min-severity medium --limit 25 --format jsonl \
    | "$PY" -c '
import csv, json, sys
w = csv.writer(sys.stdout)
w.writerow(["report_id","program","severity","bounty_usd","rrf_score","title"])
for line in sys.stdin:
    r = json.loads(line)
    if (r.get("bounty_usd") or 0) >= 1000:
        w.writerow([r["id"], r.get("program") or "unknown", r.get("severity") or "n/a", r["bounty_usd"], r["rrf_score"], r["title"]])
' > "$CSV_OUT"
fi
head -n 8 "$CSV_OUT"
echo "  (Total CSV rows incl. header: $(wc -l < "$CSV_OUT"))"

# Pipeline 2: Group lateral infosec hits by knowledge source using jq
echo ""
echo "[Pipeline 2] Cross-Source Lateral Coverage Tally (query='authentication token bypass')"
if [[ "$HAS_JQ" -eq 1 ]]; then
  "$CLI" search "authentication token bypass privilege escalation" \
    --db "$DB_PATH" --scope techniques --limit 30 --format json \
    | jq -r '.results | group_by(.source) | map({source: .[0].source, count: length, top_title: .[0].title}) | sort_by(-.count)[] | "  - \(.source): \(.count) hit(s) | top: \(.top_title[0:58])"'
else
  "$CLI" search "authentication token bypass privilege escalation" \
    --db "$DB_PATH" --scope techniques --limit 30 --format json \
    | "$PY" -c '
import collections, json, sys
res = json.loads(sys.stdin.read())["results"]
g = collections.defaultdict(list)
for r in res:
    g[r.get("source")].append(r)
for src, items in sorted(g.items(), key=lambda kv: -len(kv[1])):
    top = items[0]["title"][:58]
    print(f"  - {src}: {len(items)} hit(s) | top: {top}")
'
fi

# Pipeline 3: Filter CISA KEV actively exploited CVEs sorted by EPSS score
echo ""
echo "[Pipeline 3] CISA KEV Remote Code Execution CVEs Sorted by EPSS (JSONL -> jq)"
if [[ "$HAS_JQ" -eq 1 ]]; then
  "$CLI" search "remote code execution path traversal authentication bypass" \
    --db "$DB_PATH" --scope cves --limit 30 --format jsonl \
    | jq -s 'map(select(.kev == true)) | sort_by(-(.epss // 0))[:8][] | "  - \(.id) [CVSS \(.cvss // "n/a") | EPSS \(((.epss // 0)*1000|round)/10)% | check=\(.has_check)] \(.title[0:56])"' -r
else
  "$CLI" search "remote code execution path traversal authentication bypass" \
    --db "$DB_PATH" --scope cves --limit 30 --format jsonl \
    | "$PY" -c '
import json, sys
rows = [json.loads(l) for l in sys.stdin]
kev = sorted([r for r in rows if r.get("kev")], key=lambda r: -(r.get("epss") or 0))[:8]
for r in kev:
    epss = round((r.get("epss") or 0) * 100, 1)
    cid = r["id"]
    cvss = r.get("cvss") or "n/a"
    chk = r.get("has_check")
    title = r["title"][:56]
    print(f"  - {cid} [CVSS {cvss} | EPSS {epss}% | check={chk}] {title}")
'
fi

# Pipeline 4: Stream JSONL into Python for quick program bounty/severity stats
echo ""
echo "[Pipeline 4] Program Bounty Aggregation from JSONL Stream (query='OAuth account takeover')"
"$CLI" search "OAuth account takeover redirect_uri" \
  --db "$DB_PATH" --scope reports --limit 30 --format jsonl \
  | "$PY" -c '
import collections, json, sys
totals = collections.defaultdict(lambda: {"count": 0, "bounty": 0.0, "sevs": []})
for line in sys.stdin:
    r = json.loads(line)
    p = r.get("program") or "Unknown"
    totals[p]["count"] += 1
    totals[p]["bounty"] += float(r.get("bounty_usd") or 0.0)
    if r.get("severity"):
        totals[p]["sevs"].append(r["severity"])
for prog, st in sorted(totals.items(), key=lambda kv: (-kv[1]["bounty"], -kv[1]["count"]))[:6]:
    cnt = st["count"]
    bty = int(st["bounty"])
    sevs = ",".join(st["sevs"][:3])
    print(f"  - {prog:<22} reports={cnt:>2} | bounties=${bty:>7,} | sevs={sevs}")
'

# Pipeline 5: Batch query runner outputting a single tagged NDJSON feed
echo ""
echo "[Pipeline 5] Batch Query Runner -> Unified NDJSON Feed ($BATCH_OUT)"
QUERIES=(
  "GraphQL introspection authorization IDOR"
  "HTTP request smuggling cache poisoning"
  "SAML XML signature wrapping bypass"
  "Kubernetes RBAC privilege escalation"
)
: > "$BATCH_OUT"
for q in "${QUERIES[@]}"; do
  "$CLI" search "$q" --db "$DB_PATH" --scope all --limit 3 --format jsonl \
    | "$PY" -c '
import json, sys
q = sys.argv[1]
for line in sys.stdin:
    obj = json.loads(line)
    obj["batch_query"] = q
    print(json.dumps(obj, ensure_ascii=False))
' "$q" >> "$BATCH_OUT"
done
echo "  Wrote $(wc -l < "$BATCH_OUT") tagged records across ${#QUERIES[@]} queries to $BATCH_OUT"
echo "  Sample record keys:"
head -n 1 "$BATCH_OUT" | "$PY" -c 'import json, sys; print("   ", sorted(json.loads(sys.stdin.read()).keys()))'
