# ============================================================================
# Boresight v0.1.0 — Root Build, Verification & Operations Makefile
# Powered natively by ASMIE v0.4.0 (https://github.com/xonoxitron/asmie)
# ============================================================================

BORESIGHT_VERSION := 0.1.0
PYTHON            ?= $(shell if [ -x /usr/bin/python3.12 ]; then echo /usr/bin/python3.12; elif command -v python3.12 >/dev/null 2>&1; then command -v python3.12; else command -v python3; fi)
VENV              ?= .venv
VENV_PY           := $(VENV)/bin/python
VENV_PIP          := $(VENV)/bin/pip
VENV_CLI          := $(VENV)/bin/boresight

HOST              ?= 127.0.0.1
PORT              ?= 8787
LORA              ?=
LORA_SHA256       ?=
DOCTOR_FLAGS      ?= --fast
MCP_CLIENT        ?= all
PACK_DIR          ?= data/portable

.DEFAULT_GOAL := help

.PHONY: help setup asmie frontend doctor serve mcp-stdio mcp-config demo \
        test test-examples sync sync-lateral pipeline pack audit clean

help:
	@echo "Boresight v$(BORESIGHT_VERSION) — 100% Local Offensive-Security Intelligence Engine (ASMIE v0.4.0)"
	@echo ""
	@echo "Build & Setup Targets:"
	@echo "  make setup           Create $(VENV) (Python 3.12) and install Boresight editable"
	@echo "  make asmie           Build ASMIE v0.4.0 shared lib (libasmie.so) + CLI via CMake & run CTest"
	@echo "  make frontend        Install frontend deps, typecheck (tsc) & build offline Vite SPA"
	@echo ""
	@echo "Run & Agent Targets (100% Offline, BORESIGHT_OFFLINE=1):"
	@echo "  make doctor          Verify ASMIE, models, ONNX embedder, SQLite WAL & 6x FTS5 ($(DOCTOR_FLAGS))"
	@echo "  make serve           Start Radial Atlas + API + MCP server (HOST=$(HOST) PORT=$(PORT) [LORA=...])"
	@echo "  make mcp-stdio       Start zero-TCP read-only Stdio MCP server"
	@echo "  make mcp-config      Emit validated MCP configs (MCP_CLIENT=all|claude-code|cursor|zed|...)"
	@echo "  make demo            Run 6-pillar offline quickstart showcase (examples/01_quickstart_bootstrap/quickstart.py)"
	@echo ""
	@echo "Corpus Sync & 360° Portable Pipeline Targets:"
	@echo "  make sync            Explicit online sync: Phase A + 10 lateral feeds + Phase B backfill"
	@echo "  make sync-lateral    Explicit online sync: all 10 complementary lateral infosec feeds"
	@echo "  make pipeline        Run offline Int8 embeddings -> 5-track trainsets -> Portable Pack + verify"
	@echo "  make pack            Export & SHA-256 verify 360° Portable Knowledge Pack ($(PACK_DIR))"
	@echo ""
	@echo "Verification & Maintenance Targets:"
	@echo "  make test            Run full pytest verification suite (BORESIGHT_OFFLINE=1)"
	@echo "  make test-examples   Run end-to-end offline examples smoke suite (examples/run_all_smoke.sh)"
	@echo "  make audit           Run repository hygiene, secret, SVG/PNG, JSON, link & zero-CDN gate"
	@echo "  make clean           Remove temporary build/test caches (preserves data/ and $(VENV)/)"

setup:
	@if [ ! -x "$(VENV_PY)" ]; then \
		echo "[boresight] Creating Python virtualenv at $(VENV) using $(PYTHON)"; \
		"$(PYTHON)" -m venv "$(VENV)"; \
	fi
	"$(VENV_PIP)" install --upgrade pip setuptools wheel
	"$(VENV_PIP)" install -e ".[dev]"

asmie:
	@if [ ! -f asmie/CMakeLists.txt ]; then \
		echo "[boresight] ERROR: asmie/ submodule not initialized. Run: git submodule update --init --recursive" >&2; \
		exit 1; \
	fi
	@CMAKE_GEN=""; \
	if command -v ninja >/dev/null 2>&1; then CMAKE_GEN="-G Ninja"; fi; \
	echo "[boresight] Configuring ASMIE v0.4.0 Release build (shared lib + CLI + tests)..."; \
	cmake -S asmie -B asmie/build $$CMAKE_GEN \
		-DCMAKE_BUILD_TYPE=Release \
		-DASMIE_BUILD_SHARED=ON \
		-DASMIE_BUILD_EXAMPLES=OFF; \
	cmake --build asmie/build --parallel; \
	ctest --test-dir asmie/build --output-on-failure

frontend:
	cd frontend && npm ci && npm run typecheck && npm run build

doctor:
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" doctor $(DOCTOR_FLAGS)

serve:
	@LORA_ARGS=""; \
	if [ -n "$(LORA)" ]; then LORA_ARGS="$$LORA_ARGS --lora $(LORA)"; fi; \
	if [ -n "$(LORA_SHA256)" ]; then LORA_ARGS="$$LORA_ARGS --lora-sha256 $(LORA_SHA256)"; fi; \
	BORESIGHT_OFFLINE=1 exec "$(VENV_CLI)" serve --host "$(HOST)" --port "$(PORT)" $$LORA_ARGS

mcp-stdio:
	BORESIGHT_OFFLINE=1 exec "$(VENV_CLI)" mcp-stdio --readonly

mcp-config:
	BORESIGHT_OFFLINE=1 bash examples/04_mcp_clients/bootstrap_mcp.sh --client "$(MCP_CLIENT)"

demo:
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" examples/01_quickstart_bootstrap/quickstart.py

test:
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" -m pytest -v tests/

test-examples:
	BORESIGHT_OFFLINE=1 bash examples/run_all_smoke.sh

sync:
	bash scripts/sync_corpus.sh --full

sync-lateral:
	bash scripts/sync_corpus.sh --lateral

pipeline:
	bash scripts/build_knowledge_pack.sh

pack:
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" pack export "$(PACK_DIR)"
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" pack verify "$(PACK_DIR)/latest"

audit:
	"$(PYTHON)" scripts/check_repo.py

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache build dist backend/*.egg-info \
	       frontend/dist examples/07_portable_360_embed/c_arag_vector_search
	find backend tests scripts examples -type d -name "__pycache__" -prune -exec rm -rf {} +
	@echo "[boresight] Cleaned build/test caches (data/ and $(VENV)/ preserved)."
