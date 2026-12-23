#!/usr/bin/env bash
# ==============================================================================
# Boresight 100% Offline & Air-Gap Proof Script
# ==============================================================================
# Demonstrates and verifies that Boresight runs completely offline with zero
# external CDN requests, healthy bare-metal models/SQLite/FTS5, working local
# hybrid vector search, and a cryptographically verified Portable Knowledge Pack.
#
# Copy-paste usage (from repository root):
#   ./examples/01_quickstart_bootstrap/verify_offline.sh
#   ./examples/01_quickstart_bootstrap/verify_offline.sh --full-check
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Force strict offline runtime and clear proxy variables so nothing can phone home
export BORESIGHT_OFFLINE=1
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy || true

DB_PATH="$REPO_ROOT/data/boresight.db"
PACK_DIR="$REPO_ROOT/data/portable/latest"
DIST_DIR="$REPO_ROOT/frontend/dist"
FULL_CHECK=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --db)         DB_PATH="$2"; shift 2 ;;
    --pack)       PACK_DIR="$2"; shift 2 ;;
    --full-check) FULL_CHECK=1; shift ;;
    -h|--help)
      echo "Usage: verify_offline.sh [--db PATH] [--pack DIR] [--full-check]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

CLI="$REPO_ROOT/.venv/bin/boresight"
PY="$REPO_ROOT/.venv/bin/python"
PASS=0
FAIL=0

record_pass() { printf "[PASS] %s\n" "$1"; PASS=$((PASS + 1)); }
record_fail() { printf "[FAIL] %s\n" "$1" >&2; FAIL=$((FAIL + 1)); }

echo "================================================================================"
echo "  BORESIGHT — Offline & Air-Gap Verification Audit"
echo "================================================================================"
echo "  BORESIGHT_OFFLINE=$BORESIGHT_OFFLINE"
echo "  Database : $DB_PATH"
echo "  Pack Dir : $PACK_DIR"
echo "  SPA Dist : $DIST_DIR"
echo ""

# 1. Audit frontend/dist for 0 remote stylesheets, fonts, scripts, or CDN domains
echo "--- [1/5] Auditing frontend/dist for Zero CDN / Remote Asset Dependencies ---"
if [[ -f "$DIST_DIR/index.html" ]]; then
  HTML_CSS_URLS="$(grep -rnE 'https?://' "$DIST_DIR/index.html" "$DIST_DIR/assets/"*.css 2>/dev/null || true)"
  CDN_HITS="$(grep -rnEi \
    '(fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|googletagmanager\.com|google-analytics\.com|esm\.sh|skypack\.dev|bootstrapcdn\.com|fontawesome\.com|sentry\.io)' \
    "$DIST_DIR" 2>/dev/null || true)"
  WOFF_COUNT="$(find "$DIST_DIR/fonts" -type f -name '*.woff2' 2>/dev/null | wc -l | tr -d ' ')"

  if [[ -z "$HTML_CSS_URLS" && -z "$CDN_HITS" && "$WOFF_COUNT" -ge 1 ]]; then
    record_pass "frontend/dist has 0 URLs in HTML/CSS, 0 CDN/tracker domains, and $WOFF_COUNT self-hosted WOFF2 font(s)"
  else
    [[ -n "$HTML_CSS_URLS" ]] && echo "Found remote URLs in HTML/CSS: $HTML_CSS_URLS" >&2
    [[ -n "$CDN_HITS" ]] && echo "Found CDN references: $CDN_HITS" >&2
    record_fail "frontend/dist offline asset audit failed (woff2_count=$WOFF_COUNT)"
  fi
else
  record_fail "frontend/dist/index.html missing"
fi

# 2. Run boresight doctor (offline_mode + ASMIE + GGUF + HF tokenizer + ONNX + SQLite/FTS5)
echo ""
echo "--- [2/5] Running boresight doctor ---"
DOC_ARGS=(doctor --db "$DB_PATH" --json)
[[ "$FULL_CHECK" -eq 0 ]] && DOC_ARGS+=(--fast)
DOC_JSON="$("$CLI" "${DOC_ARGS[@]}")"
DOC_SUMMARY="$("$PY" -c '
import json, sys
d = json.loads(sys.argv[1])
by = {c["check"]: c for c in d["checks"]}
db = by["sqlite_database"]["detail"]
isa = by["asmie_v0.4.0"]["detail"]["cpu"]["arch"]
ok_v, off_v = d["ok"], by["offline_mode"]["ok"]
rep, sec, tech, cve, fts = db["reports"], db["sections"], db["techniques"], db["cves"], db["fts_tables"]
print(f"ok={ok_v} offline={off_v} isa={isa} reports={rep} sections={sec} techniques={tech} cves={cve} fts={fts}")
sys.exit(0 if ok_v else 1)
' "$DOC_JSON")" && record_pass "boresight doctor: $DOC_SUMMARY" || record_fail "boresight doctor reported issues"

# 3. Run offline hybrid search (all scopes)
echo ""
echo "--- [3/5] Running Offline Hybrid Search (All Scopes) ---"
SEARCH_JSON="$("$CLI" search "SSRF AWS metadata 169.254 bypass" --db "$DB_PATH" --mode hybrid --limit 5 --format json)"
SEARCH_SUMMARY="$("$PY" -c '
import json, sys
r = json.loads(sys.argv[1])
eff = r["effective_mode"]
res = r["results"]
assert eff == "hybrid", f"expected hybrid, got {eff}"
assert len(res) == 5, f"expected 5 hits, got {len(res)}"
emb, ms, top = r["embedder"], r["elapsed_ms"], res[0]["title"][:52]
print(f"mode={eff} embedder={emb} elapsed_ms={ms} top={top}")
' "$SEARCH_JSON")" && record_pass "boresight search (hybrid): $SEARCH_SUMMARY" || record_fail "boresight search failed"

# 4. Run offline source-scoped lateral search
echo ""
echo "--- [4/5] Running Offline Source-Scoped Search (OWASP-CheatSheets) ---"
SRC_JSON="$("$CLI" search "SSRF allowlist DNS validation" --db "$DB_PATH" --scope techniques --source OWASP-CheatSheets --limit 3 --format json)"
SRC_SUMMARY="$("$PY" -c '
import json, sys
r = json.loads(sys.argv[1])
res = r["results"]
assert len(res) > 0
assert all(x.get("source") == "OWASP-CheatSheets" for x in res)
ms, top = r["elapsed_ms"], res[0]["title"][:52]
print(f"source=OWASP-CheatSheets hits={len(res)} elapsed_ms={ms} top={top}")
' "$SRC_JSON")" && record_pass "boresight search (--source OWASP-CheatSheets): $SRC_SUMMARY" || record_fail "source-scoped search failed"

# 5. Cryptographically verify the Portable Knowledge Pack (SHA-256 + SQLite + FTS5 + ARAG v1)
echo ""
echo "--- [5/5] Verifying Portable Knowledge Pack (SHA-256 + ARAG v1) ---"
if [[ -d "$PACK_DIR" ]]; then
  PACK_JSON="$("$CLI" pack verify "$PACK_DIR")"
  PACK_SUMMARY="$("$PY" -c '
import json, sys
p = json.loads(sys.argv[1])
assert p["passed"] is True
arag, db = p["asmie_rag_v1"], p["db_checks"]
pid, vf, tf = p["pack_id"], p["verified_files"], p["total_manifest_files"]
jm, nfts = db["journal_mode"], len(db["fts5"])
av, vecs = arag["valid"], arag["total_vectors"]
print(f"pack={pid} files={vf}/{tf} journal={jm} fts5={nfts}/6 arag_v1_valid={av} vectors={vecs:,}")
' "$PACK_JSON")" && record_pass "boresight pack verify: $PACK_SUMMARY" || record_fail "pack verification failed"
else
  record_fail "Portable pack not found at $PACK_DIR"
fi

echo ""
echo "================================================================================"
echo "  Offline Audit Summary: $PASS passed, $FAIL failed"
echo "================================================================================"
[[ "$FAIL" -eq 0 ]]
