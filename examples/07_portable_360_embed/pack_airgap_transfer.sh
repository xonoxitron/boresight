#!/usr/bin/env bash
# 07 / Air-Gapped Single-File Portable Pack Transfer Demo
#
# Demonstrates end-to-end zero-lock-in air-gap portability:
#   1. Cryptographically verifies `data/portable/latest` (`23/23` SHA-256 + SQLite + 6x FTS5 + ARAG v1)
#   2. Copies ONLY standalone `boresight.db` (DELETE journal mode, zero WAL/SHM sidecars)
#      into a fresh isolated `/tmp/boresight-example-airgap-*` directory
#   3. Queries the isolated single-file DB via `BoresightKB(readonly=True)` with `BORESIGHT_OFFLINE=1`
#      and ZERO other files in the target directory (hybrid Int8+FTS5, lateral source lookup,
#      semantic `similar_reports`, and CVE lookup)
#   4. Cleans up `/tmp` automatically via `trap`

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PACK_DIR="${1:-${REPO_ROOT}/data/portable/latest}"
PYTHON="${REPO_ROOT}/.venv/bin/python"
BORESIGHT="${REPO_ROOT}/.venv/bin/boresight"

TMP_AIRGAP="$(mktemp -d /tmp/boresight-example-airgap-XXXXXX)"
cleanup() {
  if [[ -d "${TMP_AIRGAP}" ]]; then
    rm -rf "${TMP_AIRGAP}"
    echo "[4/4] Cleaned up isolated directory: ${TMP_AIRGAP}"
  fi
}
trap cleanup EXIT

echo "=== Boresight Air-Gapped Single-File KB Transfer Demo ==="
echo "Pack source  : ${PACK_DIR}"
echo "Air-gap temp : ${TMP_AIRGAP}"

echo ""
echo "[1/4] Verifying Portable Knowledge Pack (SHA-256 + SQLite + 6x FTS5 + ARAG v1)..."
VERIFY_OUT="$("${BORESIGHT}" pack verify "${PACK_DIR}")"
echo "${VERIFY_OUT}" | "${PYTHON}" -c '
import json, sys
res = json.load(sys.stdin)
assert res["passed"] is True, f"Pack verification failed: {res}"
pack_id = res["pack_id"]
vf = res["verified_files"]
tf = res["total_manifest_files"]
jm = res["db_checks"]["journal_mode"]
fts_n = len(res["db_checks"]["fts5"])
vecs = res["asmie_rag_v1"]["total_vectors"]
print(f"      PASS: pack_id={pack_id} | files={vf}/{tf} | journal_mode={jm} | fts5={fts_n}/6 ok | arag_v1={vecs:,} vecs")
'

echo ""
echo "[2/4] Copying ONLY standalone boresight.db to isolated air-gap directory..."
cp "${PACK_DIR}/boresight.db" "${TMP_AIRGAP}/boresight.db"
FILE_COUNT="$(find "${TMP_AIRGAP}" -maxdepth 1 -type f | wc -l | tr -d ' ')"
DB_SIZE_MIB="$(du -m "${TMP_AIRGAP}/boresight.db" | cut -f1)"
echo "      Files in isolated dir : ${FILE_COUNT} (boresight.db = ${DB_SIZE_MIB} MiB, zero WAL/SHM sidecars)"
ls -lh "${TMP_AIRGAP}"

echo ""
echo "[3/4] Querying isolated boresight.db via BoresightKB(readonly=True) with BORESIGHT_OFFLINE=1..."
(
  cd "${TMP_AIRGAP}"
  BORESIGHT_OFFLINE=1 \
  BORESIGHT_EMBEDDER_DIR="${REPO_ROOT}/data/models/embedders/all-MiniLM-L6-v2" \
  "${PYTHON}" - "${TMP_AIRGAP}/boresight.db" <<'PY'
import os
import sys
from pathlib import Path
from boresight.sdk import BoresightKB

db_path = Path(sys.argv[1])
# Confirm strictly one file exists in our isolated working directory
files_here = sorted(p.name for p in db_path.parent.iterdir())
assert files_here == ["boresight.db"], f"Unexpected sidecar files: {files_here}"

with BoresightKB(db_path, readonly=True) as kb:
    # 1. Hybrid dense Int8 + FTS5 RRF search
    h = kb.hybrid_search("SSRF AWS metadata 169.254 bypass", scope="reports", mode="hybrid", limit=3)
    print(f"      a) Hybrid search ({h['effective_mode']} | {h['elapsed_ms']} ms): {len(h['results'])} hits")
    for r in h["results"]:
        sev = r.get("severity") or "-"
        print(
            f"         - #{r['id']} ({r.get('program')}) [{sev}] "
            f"rrf={r.get('rrf_score', 0):.5f} cos={r.get('semantic_score', 0):.4f} - {r.get('title', '')[:56]}"
        )

    # 2. Source-filtered lateral infosec lookup
    owasp = kb.find_payloads(need="SSRF prevention allowlist", source="OWASP-CheatSheets", limit=2)
    hits = owasp.get("results") or []
    print(f"      b) Lateral OWASP-CheatSheets lookup: {len(hits)} hits")
    for p in hits[:2]:
        print(f"         - [{p.get('source')}] {p.get('topic')} :: {p.get('section')}")

    # 3. Semantic cosine nearest neighbors directly from embedded Int8 BLOBs
    sim = kb.similar_reports(341876, limit=3)
    neighbors = sim.get("neighbors") or []
    print(f"      c) Similar reports to #341876 ({sim.get('method')}): {len(neighbors)} neighbors")
    for n in neighbors[:3]:
        print(f"         - #{n['report_id']} ({n.get('program')}) cos={n.get('similarity', 0):.4f} - {n.get('title', '')[:56]}")

    # 4. Offline CVE lookup (per-technology matches)
    cves_resp = kb.find_cves(["grafana"], limit=3)
    tech_bucket = (cves_resp.get("results") or [{}])[0]
    cve_hits = tech_bucket.get("cves") or []
    print(f"      d) Offline CVE lookup (grafana): {tech_bucket.get('found', len(cve_hits))} found (showing {len(cve_hits)})")
    for c in cve_hits[:3]:
        print(f"         - {c['id']} ({c.get('severity')}, kev={bool(c.get('kev'))}) - {str(c.get('name', ''))[:58]}")

# Ensure read-only mode left zero sidecar files behind
assert sorted(p.name for p in db_path.parent.iterdir()) == ["boresight.db"]
print("      Verified: isolated directory still contains ONLY boresight.db (0 mutations, 0 sidecars).")
PY
)
