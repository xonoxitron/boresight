# ============================================================================
# Boresight v0.5.0: Root Build, Verification & Operations Makefile
# Powered natively by ASMIE v0.4.0 (https://github.com/xonoxitron/asmie)
# ============================================================================

BORESIGHT_VERSION := 0.5.0
PYTHON            ?= $(shell if [ -x /usr/bin/python3.12 ]; then echo /usr/bin/python3.12; elif command -v python3.12 >/dev/null 2>&1; then command -v python3.12; else command -v python3; fi)
VENV              ?= .venv
ifeq ($(OS),Windows_NT)
VENV_BIN          := $(VENV)/Scripts
VENV_PY           := $(VENV_BIN)/python.exe
VENV_PIP          := $(VENV_BIN)/pip.exe
VENV_CLI          := $(VENV_BIN)/boresight.exe
else
VENV_BIN          := $(VENV)/bin
VENV_PY           := $(VENV_BIN)/python
VENV_PIP          := $(VENV_BIN)/pip
VENV_CLI          := $(VENV_BIN)/boresight
endif

HOST              ?= 127.0.0.1
PORT              ?= 8787
READONLY          ?= 0
LORA              ?=
LORA_SHA256       ?=
DOCTOR_FLAGS      ?= --fast
MCP_CLIENT        ?= all
PACK_DIR          ?= data/portable
PACK_SRC          ?= $(PACK_DIR)/latest
MODEL_PROFILE     ?= full
INIT_FLAGS        ?=
EVAL_FLAGS        ?=
TARGET            ?= Shopify
HUNT_FLAGS        ?=
INPUT             ?=
ENRICH_FLAGS      ?=

.DEFAULT_GOAL := help

.PHONY: help setup init init-lite models-pull asmie native frontend doctor serve mcp-stdio \
        mcp-config demo eval eval-suite hunt enrich test test-frontend test-examples \
        sync sync-lateral pipeline pack pack-import audit clean

help:
	@echo "Boresight v$(BORESIGHT_VERSION): 100% Local Offensive-Security Intelligence Engine (ASMIE v0.4.0)"
	@echo ""
	@echo "Build, Setup & Onboarding Targets:"
	@echo "  make setup           Create $(VENV) (Python 3.12) and install Boresight editable (.[ingest,dev])"
	@echo "  make init            Guided 1-command fresh-clone bootstrap (models + corpus/pack + doctor)"
	@echo "  make init-lite       Fast embedder-only bootstrap (~22 MiB MiniLM INT8, no 1.86 GiB LLM)"
	@echo "  make models-pull     Download & SHA-256 verify local models (MODEL_PROFILE=$(MODEL_PROFILE))"
	@echo "  make asmie           Build ASMIE v0.4.0 shared lib (.so/.dylib/.dll) + CLI via CMake & run CTest"
	@echo "  make native          Build native C99 AVX2/NEON Int8 SIMD kernel (backend/boresight/native/boresight_simd.c)"
	@echo "  make frontend        Install frontend deps, typecheck (tsc) & build offline Vite SPA"
	@echo ""
	@echo "Run & Operator Workflow Targets (100% Offline, BORESIGHT_OFFLINE=1):"
	@echo "  make doctor          Verify ASMIE, models, ONNX embedder, SQLite WAL & 6x FTS5 ($(DOCTOR_FLAGS))"
	@echo "  make serve           Start Command Deck + API + MCP server (HOST=$(HOST) PORT=$(PORT) [READONLY=1] [LORA=...])"
	@echo "  make mcp-stdio       Start zero-TCP read-only Stdio MCP server"
	@echo "  make mcp-config      Emit validated MCP configs (MCP_CLIENT=all|claude-code|cursor|zed|codex|vscode|hermes|...)"
	@echo "  make hunt            Generate offline Target Attack Dossier (TARGET=$(TARGET) [HUNT_FLAGS=...])"
	@echo "  make enrich          Enrich Nuclei/Burp/SARIF/Nmap/SBOM findings (INPUT=<file> [ENRICH_FLAGS=...])"
	@echo "  make demo            Run 6-pillar offline quickstart showcase (examples/01_quickstart_bootstrap/quickstart.py)"
	@echo ""
	@echo "Corpus Sync & 360° Portable Pipeline Targets:"
	@echo "  make sync            Explicit online sync: Phase A + 10 lateral feeds + Phase B backfill"
	@echo "  make sync-lateral    Explicit online sync: all 10 complementary lateral infosec feeds"
	@echo "  make pipeline        Run offline Int8 embeddings -> 5-track trainsets -> Portable Pack + verify"
	@echo "  make pack            Export & SHA-256 verify 360° Portable Knowledge Pack ($(PACK_DIR))"
	@echo "  make pack-import     Import a Portable Pack directory or .tar.gz/.zip archive (PACK_SRC=$(PACK_SRC))"
	@echo ""
	@echo "Evaluation, Verification & Maintenance Targets:"
	@echo "  make eval            Run offline read-only retrieval & SQL benchmark harness ([EVAL_FLAGS=--strict|--quick])"
	@echo "  make eval-suite      Run full strict offline retrieval, exact-ID, SQL SLA & 30-vector red-team suite"
	@echo "  make test            Run full pytest verification suite (BORESIGHT_OFFLINE=1)"
	@echo "  make test-frontend   Run frontend typecheck, unit tests (Vitest) & zero-CDN build verification"
	@echo "  make test-examples   Run end-to-end offline examples smoke suite (examples/run_all_smoke.sh)"
	@echo "  make audit           Run repo hygiene, 24-point parity, .dockerignore, SHA pins, zero-em-dash & zero-CDN gate"
	@echo "  make clean           Remove temporary build/test caches (preserves data/ and $(VENV)/)"

setup:
	@if [ ! -x "$(VENV_PY)" ]; then \
		echo "[boresight] Creating Python virtualenv at $(VENV) using $(PYTHON)"; \
		"$(PYTHON)" -m venv "$(VENV)"; \
	fi
	"$(VENV_PIP)" install --upgrade pip setuptools wheel
	"$(VENV_PIP)" install -e ".[ingest,dev]"

init:
	"$(VENV_CLI)" init $(INIT_FLAGS)

init-lite:
	"$(VENV_CLI)" init --embedder-only $(INIT_FLAGS)

models-pull:
	"$(VENV_CLI)" models pull --profile "$(MODEL_PROFILE)"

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
	cmake --build asmie/build --config Release --parallel; \
	ctest --test-dir asmie/build -C Release --output-on-failure

native:
	@if [ -f backend/boresight/native/build_native.py ]; then \
		echo "[boresight] Building native C99 SIMD Int8 kernel via build_native.py..."; \
		if [ -x "$(VENV_PY)" ]; then "$(VENV_PY)" backend/boresight/native/build_native.py; else "$(PYTHON)" backend/boresight/native/build_native.py; fi; \
	elif [ -f backend/boresight/native/boresight_simd.c ]; then \
		echo "[boresight] Building native C99 SIMD Int8 kernel (backend/boresight/native/boresight_simd.c)..."; \
		UNAME_S="$$(uname -s 2>/dev/null || echo Linux)"; \
		EXT="so"; \
		if [ "$$UNAME_S" = "Darwin" ]; then EXT="dylib"; fi; \
		"$${CC:-cc}" -O3 -std=c99 -fno-math-errno -fPIC -shared \
			-o "backend/boresight/native/libboresight_simd.$$EXT" \
			backend/boresight/native/boresight_simd.c -lm; \
	else \
		echo "[boresight] ERROR: backend/boresight/native/boresight_simd.c not found." >&2; \
		exit 1; \
	fi

frontend:
	cd frontend && npm ci && npm run typecheck && npm run build

doctor:
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" doctor $(DOCTOR_FLAGS)

serve:
	@EXTRA_ARGS=""; \
	if [ "$(READONLY)" = "1" ]; then EXTRA_ARGS="$$EXTRA_ARGS --readonly"; fi; \
	if [ -n "$(LORA)" ]; then EXTRA_ARGS="$$EXTRA_ARGS --lora $(LORA)"; fi; \
	if [ -n "$(LORA_SHA256)" ]; then EXTRA_ARGS="$$EXTRA_ARGS --lora-sha256 $(LORA_SHA256)"; fi; \
	BORESIGHT_OFFLINE=1 exec "$(VENV_CLI)" serve --host "$(HOST)" --port "$(PORT)" $$EXTRA_ARGS

mcp-stdio:
	BORESIGHT_OFFLINE=1 exec "$(VENV_CLI)" mcp-stdio --readonly

mcp-config:
	BORESIGHT_OFFLINE=1 bash examples/04_mcp_clients/bootstrap_mcp.sh --client "$(MCP_CLIENT)"

hunt:
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" hunt "$(TARGET)" $(HUNT_FLAGS)

enrich:
	@if [ -z "$(INPUT)" ]; then \
		echo "[boresight] ERROR: Set INPUT=<path-to-scan-file> (e.g. make enrich INPUT=scan.jsonl)" >&2; \
		exit 2; \
	fi
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" enrich "$(INPUT)" $(ENRICH_FLAGS)

demo:
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" examples/01_quickstart_bootstrap/quickstart.py

eval:
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" scripts/eval_retrieval.py $(EVAL_FLAGS)

eval-suite:
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" scripts/eval_retrieval.py --strict $(EVAL_FLAGS)
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" scripts/eval_suite.py --strict

test:
	BORESIGHT_OFFLINE=1 "$(VENV_PY)" -m pytest -v tests/

test-frontend:
	cd frontend && npm run typecheck && npm test --if-present && npm run build
	"$(PYTHON)" scripts/check_repo.py --check-frontend-dist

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

pack-import:
	BORESIGHT_OFFLINE=1 "$(VENV_CLI)" pack import "$(PACK_SRC)"

audit:
	"$(PYTHON)" scripts/check_repo.py --strict-security

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache build dist backend/*.egg-info \
	       frontend/dist examples/07_portable_360_embed/c_arag_vector_search
	find backend tests scripts examples -type d -name "__pycache__" -prune -exec rm -rf {} +
	@echo "[boresight] Cleaned build/test caches (data/ and $(VENV)/ preserved)."
