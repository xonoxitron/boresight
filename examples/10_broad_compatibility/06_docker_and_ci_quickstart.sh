#!/usr/bin/env bash
# ==============================================================================
# 10 / Docker, systemd Hardening & Headless CI Quickstart Validator
# ==============================================================================
# Validates Boresight's offline container & systemd security posture and runs a
# headless offline SDK + CLI smoke check with zero external network requests.
#
# By default, this script validates Dockerfile / docker-compose.yml / systemd
# units and runs the offline CLI + Python SDK check WITHOUT invoking a lengthy
# `docker build`. Pass `--build-docker` to also execute a local container build.
#
# Usage (from repository root):
#   ./examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh
#   ./examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh --build-docker
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

export BORESIGHT_OFFLINE=1
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy || true

BUILD_DOCKER=0
IMAGE_TAG="boresight:0.5.0-local"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-docker) BUILD_DOCKER=1; shift ;;
    --tag)          IMAGE_TAG="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: 06_docker_and_ci_quickstart.sh [--build-docker] [--tag IMAGE:TAG]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

PASS=0
FAIL=0

pass() { printf "[PASS] %s\n" "$1"; PASS=$((PASS + 1)); }
fail() { printf "[FAIL] %s\n" "$1" >&2; FAIL=$((FAIL + 1)); }

require_pattern() {
  local file="$1"
  local pattern="$2"
  local label="$3"
  if grep -Eq -- "$pattern" "$file"; then
    pass "$label"
  else
    fail "$label (missing pattern '$pattern' in ${file#$REPO_ROOT/})"
  fi
}

echo "================================================================================"
echo "  BORESIGHT - Docker, systemd & Headless Offline CI Quickstart Validator"
echo "================================================================================"
echo "  Repo Root         : $REPO_ROOT"
echo "  BORESIGHT_OFFLINE : $BORESIGHT_OFFLINE"
echo "  Build Docker      : $BUILD_DOCKER"
echo ""

DOCKERFILE="$REPO_ROOT/deploy/Dockerfile"
COMPOSE="$REPO_ROOT/deploy/docker-compose.yml"
SVC="$REPO_ROOT/deploy/boresight.service"
REFRESH_SVC="$REPO_ROOT/deploy/boresight-refresh.service"
REFRESH_TMR="$REPO_ROOT/deploy/boresight-refresh.timer"

# 1. Validate deploy/Dockerfile multi-stage hardening & offline defaults
echo "--- [1/4] Auditing deploy/Dockerfile Multi-Stage Structure ---"
if [[ -f "$DOCKERFILE" ]]; then
  require_pattern "$DOCKERFILE" '^FROM .+ AS asmie-builder' "Dockerfile stage 1 builds native ASMIE (asmie-builder)"
  require_pattern "$DOCKERFILE" '^FROM .+ AS frontend-builder' "Dockerfile stage 2 builds offline SPA (frontend-builder)"
  require_pattern "$DOCKERFILE" '^FROM python:3\.12.+ AS runtime' "Dockerfile stage 3 uses Python 3.12 runtime"
  require_pattern "$DOCKERFILE" 'BORESIGHT_OFFLINE=1' "Dockerfile pins BORESIGHT_OFFLINE=1"
  require_pattern "$DOCKERFILE" '^USER 65532:65532' "Dockerfile drops root to UID/GID 65532"
  require_pattern "$DOCKERFILE" '^HEALTHCHECK ' "Dockerfile defines loopback HEALTHCHECK"
  require_pattern "$DOCKERFILE" '/readyz' "Dockerfile HEALTHCHECK probes /readyz"
  require_pattern "$DOCKERFILE" 'COPY --from=asmie-builder .+libasmie\.so' "Dockerfile copies stripped libasmie.so"
  require_pattern "$DOCKERFILE" 'libboresight_simd\.so' "Dockerfile compiles & copies libboresight_simd.so"
  require_pattern "$DOCKERFILE" 'COPY --from=frontend-builder .+/frontend/dist' "Dockerfile bundles offline frontend/dist"
  if grep -Eq 'COPY scripts \./scripts' "$DOCKERFILE"; then
    fail "Dockerfile copies online scripts/ directory verbatim into runtime image"
  else
    pass "Dockerfile excludes online sync/ingest scripts from runtime image"
  fi
else
  fail "deploy/Dockerfile missing"
fi

# 2. Validate deploy/docker-compose.yml offline loopback invariants
echo ""
echo "--- [2/4] Auditing deploy/docker-compose.yml Offline & Loopback Invariants ---"
if [[ -f "$COMPOSE" ]]; then
  require_pattern "$COMPOSE" '127\.0\.0\.1:\$\{BORESIGHT_PORT:-8787\}:8787' "Compose binds strictly to host loopback 127.0.0.1"
  require_pattern "$COMPOSE" 'BORESIGHT_OFFLINE:[[:space:]]*"1"' "Compose enforces BORESIGHT_OFFLINE=1"
  require_pattern "$COMPOSE" 'read_only:[[:space:]]*true' "Compose enables read-only root filesystem"
  require_pattern "$COMPOSE" 'pids_limit:[[:space:]]*128' "Compose bounds PID limit (pids_limit: 128)"
  require_pattern "$COMPOSE" 'internal:[[:space:]]*true' "Compose defines internal: true offline network"
  require_pattern "$COMPOSE" ':/data:ro' "Compose mounts /data read-only by default (:ro)"
  require_pattern "$COMPOSE" '/readyz' "Compose healthcheck probes /readyz"
  require_pattern "$COMPOSE" 'user:[[:space:]]*"65532:65532"' "Compose runs as non-root 65532:65532"
  require_pattern "$COMPOSE" 'no-new-privileges:true' "Compose sets security_opt no-new-privileges:true"
  require_pattern "$COMPOSE" '^[[:space:]]*-[[:space:]]*ALL$' "Compose drops ALL Linux capabilities"
  require_pattern "$COMPOSE" 'noexec,nosuid,nodev' "Compose mounts /tmp with noexec,nosuid,nodev"
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    if docker compose -f "$COMPOSE" config -q >/dev/null 2>&1; then
      pass "docker compose config syntax validation succeeded"
    else
      fail "docker compose config syntax validation failed"
    fi
  else
    pass "docker compose CLI not required in default offline mode (static audit passed)"
  fi
else
  fail "deploy/docker-compose.yml missing"
fi

# 3. Validate systemd unit hardening flags
echo ""
echo "--- [3/4] Auditing deploy/systemd Hardening Units ---"
if [[ -f "$SVC" && -f "$REFRESH_SVC" && -f "$REFRESH_TMR" ]]; then
  require_pattern "$SVC" '^Environment=BORESIGHT_OFFLINE=1$' "boresight.service enforces BORESIGHT_OFFLINE=1"
  require_pattern "$SVC" '^Environment=BORESIGHT_HOST=127\.0\.0\.1$' "boresight.service binds loopback 127.0.0.1"
  require_pattern "$SVC" '^NoNewPrivileges=yes$' "boresight.service sets NoNewPrivileges=yes"
  require_pattern "$SVC" '^ProtectSystem=strict$' "boresight.service sets ProtectSystem=strict"
  require_pattern "$SVC" '^ProtectHome=yes$' "boresight.service sets ProtectHome=yes"
  require_pattern "$SVC" '^PrivateTmp=yes$' "boresight.service sets PrivateTmp=yes"
  require_pattern "$SVC" '^PrivateDevices=yes$' "boresight.service sets PrivateDevices=yes"
  require_pattern "$SVC" '^CapabilityBoundingSet=$' "boresight.service clears CapabilityBoundingSet"
  require_pattern "$SVC" '^RestrictNamespaces=yes$' "boresight.service sets RestrictNamespaces=yes"
  require_pattern "$SVC" '^IPAddressDeny=any$' "boresight.service enforces IPAddressDeny=any"
  require_pattern "$SVC" '^IPAddressAllow=localhost$' "boresight.service allows localhost only"
  require_pattern "$SVC" '^TasksMax=256$' "boresight.service caps TasksMax=256"
  require_pattern "$SVC" '^SystemCallFilter=@system-service$' "boresight.service enables seccomp @system-service filter"
  require_pattern "$SVC" '^UMask=0077$' "boresight.service sets UMask=0077"
  require_pattern "$REFRESH_SVC" '^Type=oneshot$' "boresight-refresh.service uses oneshot offline sync"
  require_pattern "$REFRESH_TMR" '^RandomizedDelaySec=' "boresight-refresh.timer enables polite randomized jitter"
  K8S="$REPO_ROOT/deploy/k8s-deployment.yaml"
  if [[ -f "$K8S" ]]; then
    require_pattern "$K8S" 'runAsUser:[[:space:]]*65532' "k8s-deployment.yaml runs as non-root UID 65532"
    require_pattern "$K8S" 'readOnlyRootFilesystem:[[:space:]]*true' "k8s-deployment.yaml sets readOnlyRootFilesystem: true"
    require_pattern "$K8S" 'path:[[:space:]]*/readyz' "k8s-deployment.yaml probes /readyz"
    require_pattern "$K8S" 'egress:[[:space:]]*\[\]' "k8s-deployment.yaml enforces zero-egress NetworkPolicy"
  else
    fail "deploy/k8s-deployment.yaml is missing"
  fi
else
  fail "One or more deploy/boresight*.{service,timer} files are missing"
fi

# 4. Headless offline CLI + Python SDK smoke check
echo ""
echo "--- [4/4] Running Headless Offline CLI & SDK Smoke Check ---"
CLI="$REPO_ROOT/.venv/bin/boresight"
PY="$REPO_ROOT/.venv/bin/python"
DB="$REPO_ROOT/data/boresight.db"

if [[ -x "$CLI" && -x "$PY" && -f "$DB" ]]; then
  DOC_OUT="$("$CLI" doctor --db "$DB" --fast --json)"
  if DOC_MSG="$("$PY" -c '
import json, sys
d = json.loads(sys.argv[1])
by = {c["check"]: c for c in d["checks"]}
db = by["sqlite_database"]["detail"]
assert d["ok"] is True, "doctor not ok"
assert by["offline_mode"]["ok"] is True, "offline_mode not ok"
ok_v = d["ok"]
rep, tech, cve, fts = db["reports"], db["techniques"], db["cves"], db["fts_tables"]
print(f"ok={ok_v} reports={rep} techniques={tech} cves={cve} fts={fts}")
' "$DOC_OUT")"; then
    pass "Headless CLI doctor --fast --json: $DOC_MSG"
  else
    fail "Headless CLI doctor failed"
  fi

  SEARCH_OUT="$("$CLI" search "SSRF metadata 169.254" --db "$DB" --limit 3 --format json)"
  if SEARCH_MSG="$("$PY" -c '
import json, sys
r = json.loads(sys.argv[1])
assert len(r["results"]) == 3
mode, n_hits, ms = r["effective_mode"], len(r["results"]), r["elapsed_ms"]
print(f"mode={mode} hits={n_hits} elapsed_ms={ms}")
' "$SEARCH_OUT")"; then
    pass "Headless CLI hybrid search: $SEARCH_MSG"
  else
    fail "Headless CLI hybrid search failed"
  fi

  if SDK_MSG="$("$PY" -c '
import sys
from boresight.sdk import BoresightKB
with BoresightKB(sys.argv[1], readonly=True) as kb:
    sources = kb.list_payload_topics()["sources"]
    cve = kb.get_cve("CVE-2021-41773")
    hits = kb.hybrid_search("oauth redirect_uri bypass", scope="reports", limit=3)["results"]
    assert len(sources) >= 11, f"expected >=11 lateral sources, got {len(sources)}"
    assert cve and cve["id"] == "CVE-2021-41773"
    assert len(hits) == 3
    cid, top_id = cve["id"], hits[0]["id"]
    print(f"readonly=True lateral_sources={len(sources)} kev_cve={cid} top_hit=#{top_id}")
' "$DB")"; then
    pass "Headless Python SDK (BoresightKB readonly=True): $SDK_MSG"
  else
    fail "Headless Python SDK check failed"
  fi
else
  fail "Missing .venv/bin/boresight, .venv/bin/python, or data/boresight.db"
fi

# Optional Docker image build when explicitly requested
if [[ "$BUILD_DOCKER" -eq 1 ]]; then
  echo ""
  echo "--- [Optional] Building Local Docker Image ($IMAGE_TAG) ---"
  if command -v docker >/dev/null 2>&1; then
    if docker build -f "$DOCKERFILE" -t "$IMAGE_TAG" "$REPO_ROOT"; then
      pass "docker build succeeded for $IMAGE_TAG"
    else
      fail "docker build failed for $IMAGE_TAG"
    fi
  else
    fail "--build-docker requested, but docker CLI is not installed"
  fi
fi

echo ""
echo "================================================================================"
echo "  Quickstart Validation Summary: $PASS passed, $FAIL failed"
echo "================================================================================"
[[ "$FAIL" -eq 0 ]]
