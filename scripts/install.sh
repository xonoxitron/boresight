#!/usr/bin/env bash
# ==============================================================================
# Boresight v0.5.0 - Zero-Stress POSIX Installer (Linux / macOS / BSD)
# ==============================================================================
# Auto-detects OS, CPU architecture, Python 3.11-3.13, CMake/Ninja, and Node.js.
# Builds ASMIE v0.4.0 shared library + native C99 Int8 SIMD kernel, creates an
# isolated Python virtualenv, installs Boresight, optionally builds the offline
# 5-Lens Command Deck SPA, runs `boresight init`, and symlinks `boresight` into
# PREFIX/bin (default: $HOME/.local/bin).
#
# Works BOTH inside a local git checkout AND piped directly over curl:
#   curl -fsSL https://raw.githubusercontent.com/xonoxitron/boresight/main/scripts/install.sh | bash
#   ./scripts/install.sh --embedder-only
#   ./scripts/install.sh --embedder-only --from-pack ./boresight-pack.tar.gz
#   ./scripts/install.sh --uninstall
# ==============================================================================
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
INSTALL_DIR="${BORESIGHT_INSTALL_DIR:-$HOME/.local/share/boresight}"
REPO_URL="${BORESIGHT_REPO_URL:-https://github.com/xonoxitron/boresight.git}"
REPO_REF="${BORESIGHT_REF:-main}"
EMBEDDER_ONLY=0
PULL_PACK=0
FROM_PACK=""
SKIP_ASMIE=0
FORCE_ASMIE=0
SKIP_NATIVE=0
SKIP_FRONTEND=0
SKIP_INIT=0
UNINSTALL=0

usage() {
  cat <<'EOF'
Boresight v0.5.0 - Zero-Stress POSIX Installer (Linux / macOS)

Usage:
  ./scripts/install.sh [OPTIONS]
  curl -fsSL https://raw.githubusercontent.com/xonoxitron/boresight/main/scripts/install.sh | bash -s -- [OPTIONS]

Options:
  --prefix DIR         Symlink CLI binary into DIR/bin (default: $HOME/.local)
  --install-dir DIR    Clone destination when run standalone (default: $HOME/.local/share/boresight)
  --embedder-only      Bootstrap fast ~22 MiB MiniLM INT8 embedder only (skips 1.86 GiB LLM & CMake/ASMIE)
  --with-asmie         Force building ASMIE v0.4.0 even when --embedder-only is set
  --pull-pack          Attempt to download & verify the hosted Portable Knowledge Pack during init
  --from-pack PATH     Import a local Portable Knowledge Pack directory or .tar.gz/.zip archive
  --skip-asmie         Skip compiling ASMIE v0.4.0 CMake shared library
  --skip-native        Skip compiling native C99 Int8 SIMD kernel (uses NumPy fallback)
  --skip-frontend      Skip building offline React/Vite frontend SPA
  --skip-init          Install runtime only; skip `boresight init` model/corpus bootstrap
  --uninstall          Remove symlinked CLI wrapper from PREFIX/bin
  -h, --help           Show this help message
EOF
}

log_info() { printf '[boresight] %s\n' "$*"; }
log_warn() { printf '[boresight][WARN] %s\n' "$*" >&2; }
log_err()  { printf '[boresight][ERROR] %s\n' "$*" >&2; }

require_arg() {
  if [[ "$2" -lt 2 ]]; then
    log_err "Option $1 requires a value (try --help)"
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)        require_arg "$1" "$#"; PREFIX="$2"; shift 2 ;;
    --prefix=*)      PREFIX="${1#--prefix=}"; shift ;;
    --install-dir)   require_arg "$1" "$#"; INSTALL_DIR="$2"; shift 2 ;;
    --install-dir=*) INSTALL_DIR="${1#--install-dir=}"; shift ;;
    --embedder-only) EMBEDDER_ONLY=1; shift ;;
    --with-asmie)    FORCE_ASMIE=1; shift ;;
    --pull-pack)     PULL_PACK=1; shift ;;
    --from-pack)     require_arg "$1" "$#"; FROM_PACK="$2"; shift 2 ;;
    --from-pack=*)   FROM_PACK="${1#--from-pack=}"; shift ;;
    --skip-asmie)    SKIP_ASMIE=1; shift ;;
    --skip-native)   SKIP_NATIVE=1; shift ;;
    --skip-frontend) SKIP_FRONTEND=1; shift ;;
    --skip-init)     SKIP_INIT=1; shift ;;
    --uninstall)     UNINSTALL=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               log_err "Unknown option: $1 (try --help)"; exit 2 ;;
  esac
done

if [[ "$UNINSTALL" -eq 1 ]]; then
  log_info "Removing boresight wrapper from $PREFIX/bin/boresight ..."
  rm -f -- "$PREFIX/bin/boresight"
  log_info "Uninstall complete. Local data under $INSTALL_DIR/data was preserved."
  exit 0
fi

# Resolve --from-pack to an absolute path BEFORE changing directories to REPO_ROOT
if [[ -n "$FROM_PACK" ]]; then
  if [[ ! -e "$FROM_PACK" ]]; then
    log_err "--from-pack path does not exist: $FROM_PACK"
    exit 2
  fi
  if [[ -d "$FROM_PACK" ]]; then
    FROM_PACK="$(cd "$FROM_PACK" && pwd)"
  else
    FROM_PACK="$(cd "$(dirname "$FROM_PACK")" && pwd)/$(basename "$FROM_PACK")"
  fi
fi

# In --embedder-only mode, skip CMake/ASMIE compilation by default for fast zero-compiler setup
if [[ "$EMBEDDER_ONLY" -eq 1 && "$FORCE_ASMIE" -eq 0 ]]; then
  SKIP_ASMIE=1
fi

# 1. Detect existing repository checkout or shallow-clone into INSTALL_DIR
REPO_ROOT=""
if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  CAND_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
  if [[ -f "$CAND_ROOT/pyproject.toml" && -f "$CAND_ROOT/db/schema.sql" ]]; then
    REPO_ROOT="$CAND_ROOT"
  fi
fi
if [[ -z "$REPO_ROOT" && -f "./pyproject.toml" && -f "./db/schema.sql" ]]; then
  REPO_ROOT="$(pwd)"
fi

if [[ -z "$REPO_ROOT" ]]; then
  command -v git >/dev/null 2>&1 || { log_err "git is required for standalone install."; exit 1; }
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    log_info "Updating existing checkout at $INSTALL_DIR ..."
    git -C "$INSTALL_DIR" fetch --depth 1 origin "$REPO_REF"
    git -C "$INSTALL_DIR" checkout -q FETCH_HEAD
    git -C "$INSTALL_DIR" submodule update --init --recursive
  else
    mkdir -p "$(dirname "$INSTALL_DIR")"
    log_info "Cloning Boresight ($REPO_REF) with ASMIE v0.4.0 submodule into $INSTALL_DIR ..."
    git clone --depth 1 --branch "$REPO_REF" --recurse-submodules "$REPO_URL" "$INSTALL_DIR"
  fi
  REPO_ROOT="$INSTALL_DIR"
fi

cd "$REPO_ROOT"

OS_NAME="$(uname -s 2>/dev/null || echo Linux)"
ARCH_NAME="$(uname -m 2>/dev/null || echo x86_64)"
log_info "Host      : $OS_NAME ($ARCH_NAME)"
log_info "Checkout  : $REPO_ROOT"
log_info "CLI Prefix: $PREFIX/bin"

# 2. Pick Python 3.12 -> 3.13 -> 3.11
PY_BIN=""
for cand in /usr/bin/python3.12 python3.12 python3.13 python3.11 python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      PY_BIN="$(command -v "$cand")"
      break
    fi
  fi
done
if [[ -z "$PY_BIN" ]]; then
  log_err "Python >= 3.11 not found. Install Python 3.12 and re-run."
  exit 1
fi
PY_VER="$("$PY_BIN" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
PY_MM="$("$PY_BIN" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
log_info "Python    : $PY_BIN ($PY_VER)"

# 3. Preflight venv + ensurepip before creating virtualenv (prevents partial .venv on minimal Debian/Ubuntu)
VENV_DIR="$REPO_ROOT/.venv"
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  if ! "$PY_BIN" -c 'import venv, ensurepip' >/dev/null 2>&1; then
    log_err "Python $PY_VER is missing venv/ensurepip support."
    log_err "On Debian/Ubuntu, install it first: sudo apt-get update && sudo apt-get install -y python${PY_MM}-venv"
    exit 1
  fi
  log_info "Creating virtualenv at $VENV_DIR ..."
  "$PY_BIN" -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/pip" install --upgrade pip setuptools wheel
if [[ "$EMBEDDER_ONLY" -eq 1 ]]; then
  "$VENV_DIR/bin/pip" install -e "."
else
  "$VENV_DIR/bin/pip" install -e ".[ingest,dev]"
fi

# 4. Build ASMIE v0.4.0 shared library (.so / .dylib)
if [[ "$SKIP_ASMIE" -eq 0 ]]; then
  if [[ -f "$REPO_ROOT/asmie/CMakeLists.txt" ]] && command -v cmake >/dev/null 2>&1; then
    CMAKE_GEN=()
    if command -v ninja >/dev/null 2>&1; then
      CMAKE_GEN=(-G Ninja)
    fi
    log_info "Building ASMIE v0.4.0 shared library..."
    if cmake -S asmie -B asmie/build "${CMAKE_GEN[@]}" \
      -DCMAKE_BUILD_TYPE=Release \
      -DASMIE_BUILD_SHARED=ON \
      -DASMIE_BUILD_EXAMPLES=OFF \
      && cmake --build asmie/build --config Release --parallel; then
      ctest --test-dir asmie/build -C Release --output-on-failure || \
        log_warn "ASMIE CTest reported warnings; check build logs."
    else
      log_warn "ASMIE CMake build failed (check C/C++ compiler or delete stale asmie/build); continuing in embedder-only capable mode."
    fi
  else
    log_warn "Skipping ASMIE build (cmake or asmie/ submodule unavailable; embedder-only mode still works)."
  fi
elif [[ "$EMBEDDER_ONLY" -eq 1 ]]; then
  log_info "Embedder-only mode: skipped ASMIE CMake build (pass --with-asmie to build libasmie)."
fi

# 5. Build native C99 Int8 SIMD kernel (optional fast path)
if [[ "$SKIP_NATIVE" -eq 0 && -f "$REPO_ROOT/backend/boresight/native/build_native.py" ]]; then
  if command -v cc >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1; then
    log_info "Building native C99 Int8 SIMD kernel..."
    PYTHONPATH="$REPO_ROOT/backend" "$VENV_DIR/bin/python" -m boresight.native.build_native || \
      log_warn "Native SIMD build skipped; NumPy fallback will be used."
  else
    log_warn "No C compiler found for native SIMD kernel; NumPy fallback will be used."
  fi
fi

# 6. Build offline frontend SPA when Node.js is available
if [[ "$SKIP_FRONTEND" -eq 0 ]]; then
  if command -v npm >/dev/null 2>&1 && [[ -f "$REPO_ROOT/frontend/package.json" ]]; then
    log_info "Building offline 5-Lens Command Deck SPA..."
    (cd "$REPO_ROOT/frontend" && npm ci && npm run typecheck && npm run build)
  else
    log_warn "Skipping frontend SPA build (npm not found; CLI, SDK, MCP & APIs still work)."
  fi
fi

# 7. Install CLI wrapper into PREFIX/bin/boresight
mkdir -p "$PREFIX/bin"
ln -sf "$VENV_DIR/bin/boresight" "$PREFIX/bin/boresight"
log_info "Linked CLI: $PREFIX/bin/boresight -> $VENV_DIR/bin/boresight"

# 8. Guided onboarding (`boresight init`)
if [[ "$SKIP_INIT" -eq 0 ]]; then
  INIT_ARGS=()
  if [[ "$EMBEDDER_ONLY" -eq 1 ]]; then
    INIT_ARGS+=(--embedder-only)
  fi
  if [[ -n "$FROM_PACK" ]]; then
    INIT_ARGS+=(--from-pack "$FROM_PACK")
  elif [[ "$PULL_PACK" -eq 1 ]]; then
    if "$VENV_DIR/bin/boresight" init --help 2>&1 | grep -q -- "--pull-pack"; then
      INIT_ARGS+=(--pull-pack)
    else
      log_warn "--pull-pack not yet configured in local CLI; proceeding with model bootstrap."
    fi
  fi
  log_info "Running boresight init ${INIT_ARGS[*]:-} ..."
  "$VENV_DIR/bin/boresight" init "${INIT_ARGS[@]}" || \
    log_warn "boresight init reported pending corpus/pack step (see output above)."
fi

log_info "Installation complete!"
case ":$PATH:" in
  *":$PREFIX/bin:"*) ;;
  *)
    printf '\n  Add Boresight to your shell PATH:\n'
    printf '    export PATH="%s/bin:%s"\n' "$PREFIX" "\$PATH"
    ;;
esac
printf '\n  Quick verification (100%% offline):\n'
printf '    BORESIGHT_OFFLINE=1 "%s/bin/boresight" --version\n' "$PREFIX"
printf '    BORESIGHT_OFFLINE=1 "%s/bin/boresight" doctor --fast%s\n' "$PREFIX" "$([[ "$EMBEDDER_ONLY" -eq 1 ]] && echo " --embedder-only" || echo "")"
printf '    BORESIGHT_OFFLINE=1 "%s/bin/boresight" serve --host 127.0.0.1 --port 8787\n' "$PREFIX"
