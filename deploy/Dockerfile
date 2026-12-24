# Boresight v0.3.0: Multi-Stage Hardened Container Image
# 100% Local Offensive-Security Intelligence Engine powered by ASMIE v0.4.0
#
# Build:
#   docker build -f deploy/Dockerfile -t boresight:0.3.0 .
#
# Run (mount local ./data read-only with BORESIGHT_READONLY=1 to avoid UID-1000 WAL conflicts):
#   docker run --rm -p 127.0.0.1:8787:8787 -e BORESIGHT_READONLY=1 -v "$(pwd)/data:/data:ro" boresight:0.3.0
#
# Writable run (when ./data is owned by UID:GID 65532:65532):
#   docker run --rm -p 127.0.0.1:8787:8787 -e BORESIGHT_READONLY=0 -v "$(pwd)/data:/data" boresight:0.3.0

# ============================================================================
# Stage 1: Native ASMIE v0.4.0 Assembly & C99 Builder
# ============================================================================
FROM debian:bookworm-slim AS asmie-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        ninja-build \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src/asmie
COPY asmie/CMakeLists.txt asmie/Makefile ./
COPY asmie/include ./include
COPY asmie/pkg ./pkg
COPY asmie/src ./src

RUN cmake -S . -B build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DASMIE_BUILD_SHARED=ON \
        -DASMIE_BUILD_EXAMPLES=OFF \
        -DASMIE_BUILD_TESTS=OFF \
        -DASMIE_BUILD_BENCHES=OFF \
    && cmake --build build --parallel \
    && strip --strip-unneeded build/libasmie.so* build/asmie-cli

# ============================================================================
# Stage 2: Offline Vite + React + TypeScript Radial Atlas Frontend Builder
# ============================================================================
FROM node:22-bookworm-slim AS frontend-builder

WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/tsconfig.json frontend/vite.config.ts frontend/index.html ./
COPY frontend/public ./public
COPY frontend/src ./src

RUN npm run typecheck && npm run build

# ============================================================================
# Stage 3: Minimal Non-Root Offline Python 3.12 Production Runtime
# ============================================================================
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="Boresight" \
      org.opencontainers.image.description="100% local offensive-security intelligence engine and radial vulnerability atlas powered by ASMIE v0.4.0" \
      org.opencontainers.image.source="https://github.com/xonoxitron/boresight" \
      org.opencontainers.image.version="0.3.0" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    BORESIGHT_ROOT=/app \
    BORESIGHT_DATA_DIR=/data \
    BORESIGHT_DB=/data/boresight.db \
    BORESIGHT_MODELS_DIR=/data/models \
    BORESIGHT_ASMIE_LIB=/usr/local/lib/libasmie.so \
    BORESIGHT_ASMIE_PY_DIR=/app/asmie/bindings/python \
    BORESIGHT_OFFLINE=1 \
    BORESIGHT_READONLY=1 \
    BORESIGHT_HOST=0.0.0.0 \
    BORESIGHT_PORT=8787

RUN groupadd --gid 65532 boresight \
    && useradd --uid 65532 --gid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin boresight \
    && mkdir -p /app/asmie/bindings/python /app/frontend/dist /app/scripts /data \
    && chown -R 65532:65532 /app /data

WORKDIR /app

COPY pyproject.toml README.md ./
COPY backend ./backend
COPY db ./db
COPY scripts ./scripts
COPY asmie/bindings/python/asmie.py /app/asmie/bindings/python/asmie.py
COPY --from=asmie-builder /src/asmie/build/libasmie.so* /usr/local/lib/
COPY --from=asmie-builder /src/asmie/build/asmie-cli /usr/local/bin/asmie-cli
COPY --from=frontend-builder /src/frontend/dist /app/frontend/dist

RUN pip install --no-cache-dir . \
    && ldconfig \
    && chmod 0555 /usr/local/bin/asmie-cli /usr/local/lib/libasmie.so* \
    && chown -R 65532:65532 /app

USER 65532:65532
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=20s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/v1/system/health', timeout=2).read()"]

ENTRYPOINT ["boresight"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787"]
