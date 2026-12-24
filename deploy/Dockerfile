# Boresight v0.5.0: Multi-Stage Hardened Offline Container Image
# 100% Local Offensive-Security Intelligence Engine powered by ASMIE v0.4.0
#
# Build:
#   docker build -f deploy/Dockerfile -t boresight:0.5.0 .
#
# Run strictly offline & read-only (recommended for host bind mounts):
#   docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=128 \
#     --tmpfs /tmp:size=512m,noexec,nosuid,nodev \
#     -e BORESIGHT_READONLY=1 -v "$(pwd)/data:/data:ro" boresight:0.5.0 doctor --fast --embedder-only
#
# Serve on loopback with immutable corpus (:ro) and optional writable state DB overlay:
#   docker run --rm --read-only --cap-drop=ALL --pids-limit=128 \
#     --tmpfs /tmp:size=512m,noexec,nosuid,nodev \
#     -p 127.0.0.1:8787:8787 -e BORESIGHT_READONLY=1 \
#     -v "$(pwd)/data:/data:ro" boresight:0.5.0

# ============================================================================
# Stage 1: Native ASMIE v0.4.0 & Boresight C99 SIMD Kernel Builder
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

RUN ASM_FLAGS="" \
    && if [ "$(uname -m)" = "aarch64" ]; then ASM_FLAGS="-march=armv8.2-a+dotprod+fp16+i8mm"; fi \
    && cmake -S . -B build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_FLAGS="-Wno-error=stringop-overflow" \
        -DCMAKE_ASM_FLAGS="${ASM_FLAGS}" \
        -DASMIE_BUILD_SHARED=ON \
        -DASMIE_BUILD_EXAMPLES=OFF \
        -DASMIE_BUILD_TESTS=OFF \
        -DASMIE_BUILD_BENCHES=OFF \
    && cmake --build build --parallel \
    && strip --strip-unneeded build/libasmie.so* build/asmie-cli

# Compile portable C99 Int8 SIMD kernel (runtime CPUID AVX2 / NEON dispatch)
# and tiny static C loopback healthcheck probe (<2 ms, zero Python startup overhead)
WORKDIR /src/native
COPY backend/boresight/native/boresight_simd.c ./
RUN gcc -O3 -std=c99 -Wall -Wextra -fno-math-errno -shared -fPIC \
        -o libboresight_simd.so boresight_simd.c -lm \
    && strip --strip-unneeded libboresight_simd.so \
    && cat <<'EOF' > bs_healthcheck.c
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *path = (argc > 1 && argv[1][0] == '/') ? argv[1] : "/readyz";
    const char *env_port = getenv("BORESIGHT_PORT");
    int port = (env_port && env_port[0]) ? atoi(env_port) : 8787;
    if (port <= 0 || port > 65535) port = 8787;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return 1; }
    char req[256];
    int n = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", path);
    if (n <= 0 || n >= (int)sizeof(req) || write(fd, req, (size_t)n) != n) { close(fd); return 1; }
    char buf[128];
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r < 12) return 1;
    buf[r] = '\0';
    return (strncmp(buf, "HTTP/1.", 7) == 0 && strncmp(buf + 8, " 200", 4) == 0) ? 0 : 1;
}
EOF
    && (gcc -O2 -static -s -Wall -Wextra -o bs-healthcheck bs_healthcheck.c \
        || gcc -O2 -s -Wall -Wextra -o bs-healthcheck bs_healthcheck.c)

# ============================================================================
# Stage 2: Offline Vite + React + TypeScript 5-Lens Command Deck Builder
# ============================================================================
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS frontend-builder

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
      org.opencontainers.image.description="100% local offensive-security intelligence engine and 5-lens optical command deck powered by ASMIE v0.4.0" \
      org.opencontainers.image.source="https://github.com/xonoxitron/boresight" \
      org.opencontainers.image.version="0.5.0" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    BORESIGHT_ROOT=/app \
    BORESIGHT_DATA_DIR=/data \
    BORESIGHT_DB=/data/boresight.db \
    BORESIGHT_MODELS_DIR=/data/models \
    BORESIGHT_WORK_DIR=/tmp/boresight \
    BORESIGHT_ASMIE_LIB=/usr/local/lib/libasmie.so \
    BORESIGHT_ASMIE_PY_DIR=/app/asmie/bindings/python \
    BORESIGHT_OFFLINE=1 \
    BORESIGHT_READONLY=1 \
    BORESIGHT_HOST=0.0.0.0 \
    BORESIGHT_PORT=8787

RUN groupadd --gid 65532 boresight \
    && useradd --uid 65532 --gid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin boresight \
    && mkdir -p /app/asmie/bindings/python /app/frontend/dist /app/scripts /data \
    && chown 65532:65532 /data

WORKDIR /app

COPY pyproject.toml README.md ./
COPY backend ./backend
COPY db ./db
# Strictly exclude online ingestion scripts (scripts/sync_corpus.sh, scripts/boresight_ingest.py)
# from the offline runtime container image; include offline audit & retrieval evaluation tools only.
COPY scripts/check_repo.py scripts/eval_retrieval.py scripts/eval_suite.py /app/scripts/
COPY asmie/bindings/python/asmie.py /app/asmie/bindings/python/asmie.py
COPY --from=asmie-builder /src/asmie/build/libasmie.so* /usr/local/lib/
COPY --from=asmie-builder /src/asmie/build/asmie-cli /usr/local/bin/asmie-cli
COPY --from=asmie-builder /src/native/bs-healthcheck /usr/local/bin/bs-healthcheck
COPY --from=asmie-builder /src/native/libboresight_simd.so /app/backend/boresight/native/libboresight_simd.so
COPY --from=asmie-builder /src/native/libboresight_simd.so /usr/local/lib/libboresight_simd.so
COPY --from=frontend-builder /src/frontend/dist /app/frontend/dist

# Install non-editable package, lock /app strictly root:root read-only (0555 dirs / 0444 files)
RUN pip install --no-cache-dir . \
    && ldconfig \
    && chmod 0555 /usr/local/bin/asmie-cli /usr/local/bin/bs-healthcheck /usr/local/lib/libasmie.so* /usr/local/lib/libboresight_simd.so \
    && chown -R root:root /app \
    && find /app -type d -exec chmod 0555 {} + \
    && find /app -type f -exec chmod 0444 {} +

USER 65532:65532
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=20s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/bs-healthcheck", "/readyz"]

ENTRYPOINT ["boresight"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787"]
