# Boresight Air-Gapped & Disconnected Operations Runbook (`v0.5.0`)

This runbook covers transferring, verifying, operating, and refreshing **Boresight** inside strictly disconnected (SCIF, OT, sovereign cloud, or restricted corporate) environments with zero outbound network access.

---

## 1. Two-Zone Operating Model

Boresight cleanly separates **online staging** from **air-gapped runtime**:

| Zone | Network Access | Allowed Commands | Artifacts Produced |
| :--- | :--- | :--- | :--- |
| **Zone A: Staging Host** | Controlled egress (GitHub, HF, NVD/CISA/FIRST) | `boresight models pull`, `make sync`, `make pipeline`, `pip wheel`, `docker save` | Wheelhouse (`wheels/`), verified models (`models/`), Portable Pack (`boresight-pack.tar.gz`), OCI tarball (`boresight-0.5.0.tar`), `SHA256SUMS` |
| **Zone B: Air-Gapped Host** | **Zero egress (`BORESIGHT_OFFLINE=1`)** | `boresight pack verify`, `boresight pack import`, `boresight doctor`, `boresight serve --readonly`, `boresight mcp-stdio --readonly`, `hunt`, `enrich` | Local analysis dossiers, SARIF reports, engagement workspaces (`BORESIGHT_STATE_DB`) |

---

## 2. Staging Bundle Preparation (Zone A)

Run the following on the connected staging workstation to assemble a self-contained transfer bundle:

```bash
export BUNDLE_DIR="/tmp/boresight-airgap-v0.5.0"
mkdir -p "$BUNDLE_DIR"/{wheels,models,pack,image}

# 1. Build offline wheelhouse (Python 3.12 matching target OS/arch)
.venv/bin/pip wheel --wheel-dir "$BUNDLE_DIR/wheels" .

# 2. Pull & cryptographically verify local models
#    Use --profile embedder-only (~22 MiB) OR --profile full (~1.9 GiB)
.venv/bin/boresight models pull --profile full
.venv/bin/boresight models verify --profile full
cp -a data/models/llm data/models/embedders "$BUNDLE_DIR/models/"

# 3. Export & verify the 360-degree Portable Knowledge Pack (exclude_private=True)
BORESIGHT_OFFLINE=1 .venv/bin/boresight pack export data/portable
BORESIGHT_OFFLINE=1 .venv/bin/boresight pack verify data/portable/latest
tar -C data/portable -czf "$BUNDLE_DIR/pack/boresight-pack-latest.tar.gz" \
    "$(basename "$(python3 -c 'from pathlib import Path; print(Path("data/portable/latest").resolve())')")"

# 4. Optional: build & export multi-stage hardened OCI image (no online ingest scripts)
docker build -f deploy/Dockerfile -t boresight:0.5.0 .
docker save boresight:0.5.0 | gzip -c > "$BUNDLE_DIR/image/boresight-0.5.0-oci.tar.gz"

# 5. Record top-level transfer manifest
(cd "$BUNDLE_DIR" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
```

---

## 3. Air-Gapped Verification & Import (Zone B)

After transferring `$BUNDLE_DIR` across approved media into the air-gapped enclave:

```bash
# 1. Verify transfer media integrity BEFORE touching anything
(cd "$BUNDLE_DIR" && sha256sum -c SHA256SUMS)

# 2. Enforce strict offline mode in shell environment
export BORESIGHT_OFFLINE=1
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

# 3A. Bare-metal Python install from offline wheelhouse (zero PyPI calls)
python3.12 -m venv /opt/boresight/.venv
/opt/boresight/.venv/bin/pip install --no-index --find-links "$BUNDLE_DIR/wheels" boresight

# 3B. Install verified models & import Portable Knowledge Pack
mkdir -p /var/lib/boresight/data/models
cp -a "$BUNDLE_DIR/models/"* /var/lib/boresight/data/models/
/opt/boresight/.venv/bin/boresight pack import \
    "$BUNDLE_DIR/pack/boresight-pack-latest.tar.gz" \
    /var/lib/boresight/data/boresight.db --overwrite

# 4. Full cryptographic verification (models SHA-256 + SQLite + 6x FTS5 + ASMIE)
BORESIGHT_DATA_DIR=/var/lib/boresight/data \
BORESIGHT_MODELS_DIR=/var/lib/boresight/data/models \
  /opt/boresight/.venv/bin/boresight doctor --db /var/lib/boresight/data/boresight.db
```

---

## 4. Hardened Runtime Deployment Patterns (Zone B)

### Pattern A: Docker / Podman with Immutable Corpus (`:ro`) + State DB Overlay
Load the offline container tarball (`docker load < boresight-0.5.0-oci.tar.gz`) and launch with `--network=none` or the `internal: true` Compose bridge:

```bash
# Pure zero-network batch enrichment (zero egress sockets possible)
docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=128 \
  --tmpfs /tmp:size=512m,noexec,nosuid,nodev \
  -v /var/lib/boresight/data:/data:ro \
  -v /scans:/scans:ro \
  boresight:0.5.0 enrich /scans/nuclei.jsonl --fail-on kev

# Loopback Command Deck + API with immutable corpus (:ro) and writable state overlay (:rw)
mkdir -p /var/lib/boresight/state && chown 65532:65532 /var/lib/boresight/state
docker run -d --name boresight --read-only --cap-drop=ALL --pids-limit=128 \
  --tmpfs /tmp:size=512m,noexec,nosuid,nodev \
  -p 127.0.0.1:8787:8787 \
  -e BORESIGHT_OFFLINE=1 \
  -e BORESIGHT_READONLY=1 \
  -e BORESIGHT_STATE_DB=/state/boresight-state.db \
  -e BORESIGHT_WORK_DIR=/state/work \
  -v /var/lib/boresight/data:/data:ro \
  -v /var/lib/boresight/state:/state:rw \
  boresight:0.5.0
```

### Pattern B: Hardened `systemd` Service (`IPAddressDeny=any`)
Install [`../deploy/boresight.service`](../deploy/boresight.service) on Linux hosts. It enforces `IPAddressDeny=any`, `IPAddressAllow=localhost`, `ProtectSystem=strict`, `PrivateDevices=yes`, `TasksMax=256`, `CapabilityBoundingSet=`, and `SystemCallFilter=@system-service`, and pins `BORESIGHT_MODELS_DIR=/var/lib/boresight/data/models`.

On the **Zone A staging host only**, enable [`../deploy/boresight-refresh.timer`](../deploy/boresight-refresh.timer) (`Sun 03:30 + 45m` jitter) to automate weekly corpus refreshes and Portable Pack exports.

### Pattern C: Hardened Kubernetes (`deploy/k8s-deployment.yaml`)
Apply [`../deploy/k8s-deployment.yaml`](../deploy/k8s-deployment.yaml), which provisions UID `65532`, `readOnlyRootFilesystem: true`, `/healthz` + `/readyz` probes, read-only corpus PVC, and a zero-egress `NetworkPolicy` (`egress: []`).

---

## 5. Air-Gap Verification Checklist

Run these assertions after every upgrade or pack swap:

1. `BORESIGHT_OFFLINE=1 boresight doctor --fast --json` reports `"ok": true` and `"offline_mode": true`.
2. `curl -fsS http://127.0.0.1:8787/readyz` returns HTTP `200`.
3. `python3 scripts/check_repo.py --strict-security --check-frontend-dist` reports `0` errors and `0` external CDN URLs.
4. `ss -tunap | grep boresight` shows listening socket on `127.0.0.1:8787` only and **0** outbound connections.
5. `examples/01_quickstart_bootstrap/verify_offline.sh` passes all 5 air-gap proof gates.
