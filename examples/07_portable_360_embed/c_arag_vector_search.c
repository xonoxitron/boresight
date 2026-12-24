/*
 * 07 / Pure ISO C99 Zero-Dependency `ARAG v1` Vector Search (`asmie_rag_v1.bin`)
 *
 * Parses Boresight's 64-byte-aligned single-file `vectors/asmie_rag_v1.bin`
 * directly in standard C99 with ZERO external libraries (includes inline
 * FIPS 180-4 SHA-256 verification of the trailing 32-byte digest).
 *
 * Binary layout (Little-Endian, matches backend/boresight/pipeline/pack_exporter.py):
 *   [0..63]                   Header (64 B): `<4sHHIIIIQQQ16s`
 *   [64 .. 64+64*n_scopes)    Scope directory (64 B each): `<16sQQQQQQ`
 *   [data_offset .. EOF-32)   64-byte aligned `ids(u64)`, `q(i8)`, `scales(f32)`, `norms(f32)`
 *   [EOF-32 .. EOF)           Trailing SHA-256 over [0..EOF-32)
 *
 * Build & run:
 *   gcc -O3 -std=c99 -Wall -Wextra -o c_arag_vector_search c_arag_vector_search.c -lm
 *   ./c_arag_vector_search [arag_path] [scope] [query_id] [top_k] [bench_iters]
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <malloc.h>
#include <windows.h>
#else
#include <time.h>
#endif

#define ARAG_HEADER_SIZE     64u
#define ARAG_DIR_ENTRY_SIZE  64u
#define ARAG_FLAG_INT8_NORM  (1u << 0)
#define ARAG_FLAG_HAS_SHA256 (1u << 1)
#define MAX_SCOPES           16u
#define MAX_TOP_K            64

/* ---------------- Minimal inline ISO C99 SHA-256 (FIPS 180-4) ---------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} sha256_ctx_t;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_compute(const uint8_t *buf, size_t len, uint8_t out[32]) {
    sha256_ctx_t ctx;
    ctx.datalen = 0;
    ctx.bitlen = 0;
    ctx.state[0] = 0x6a09e667u; ctx.state[1] = 0xbb67ae85u;
    ctx.state[2] = 0x3c6ef372u; ctx.state[3] = 0xa54ff53au;
    ctx.state[4] = 0x510e527fu; ctx.state[5] = 0x9b05688cu;
    ctx.state[6] = 0x1f83d9abu; ctx.state[7] = 0x5be0cd19u;

    size_t i = 0;
    while (i + 64 <= len) {
        sha256_transform(&ctx, buf + i);
        ctx.bitlen += 512;
        i += 64;
    }
    while (i < len) {
        ctx.data[ctx.datalen++] = buf[i++];
    }

    size_t pos = ctx.datalen;
    ctx.bitlen += (uint64_t)ctx.datalen * 8u;
    ctx.data[pos++] = 0x80u;
    if (pos > 56) {
        while (pos < 64) ctx.data[pos++] = 0x00u;
        sha256_transform(&ctx, ctx.data);
        pos = 0;
    }
    while (pos < 56) ctx.data[pos++] = 0x00u;
    for (int k = 7; k >= 0; --k) {
        ctx.data[pos++] = (uint8_t)((ctx.bitlen >> (k * 8)) & 0xffu);
    }
    sha256_transform(&ctx, ctx.data);

    for (int j = 0; j < 8; ++j) {
        out[j * 4]     = (uint8_t)((ctx.state[j] >> 24) & 0xffu);
        out[j * 4 + 1] = (uint8_t)((ctx.state[j] >> 16) & 0xffu);
        out[j * 4 + 2] = (uint8_t)((ctx.state[j] >> 8) & 0xffu);
        out[j * 4 + 3] = (uint8_t)(ctx.state[j] & 0xffu);
    }
}

/* ---------------- Little-Endian Binary Readers & ARAG Structs ---------------- */

static uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4) << 32);
}

typedef struct {
    char     magic[5];
    uint16_t version;
    uint16_t header_size;
    uint32_t dim;
    uint32_t n_scopes;
    uint32_t flags;
    uint32_t reserved;
    uint64_t total_vectors;
    uint64_t dir_offset;
    uint64_t data_offset;
    char     model_tag[17];
} arag_header_t;

typedef struct {
    char     scope_name[17];
    uint64_t count;
    uint64_t ids_offset;
    uint64_t q_offset;
    uint64_t scales_offset;
    uint64_t norms_offset;
    uint64_t reserved;
} arag_scope_t;

typedef struct {
    uint64_t row_idx;
    uint64_t id_u64;
    float    cos_norm;
    float    cos_scale;
} topk_hit_t;

static double now_us(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * 1e6 / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
#endif
}

static void *alloc_aligned_64(size_t size) {
#ifdef _WIN32
    return _aligned_malloc(size, 64);
#else
    void *ptr = NULL;
    if (posix_memalign(&ptr, 64, size) != 0) {
        return NULL;
    }
    return ptr;
#endif
}

static void free_aligned_64(void *ptr) {
#ifdef _WIN32
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

static int file_exists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fclose(f);
    return 1;
}

static inline int32_t dot_i8_vec(const int8_t *a, const int8_t *b, uint32_t dim) {
    int32_t acc0 = 0, acc1 = 0, acc2 = 0, acc3 = 0;
    uint32_t d = 0;
    for (; d + 8 <= dim; d += 8) {
        acc0 += (int32_t)a[d]     * (int32_t)b[d];
        acc1 += (int32_t)a[d + 1] * (int32_t)b[d + 1];
        acc2 += (int32_t)a[d + 2] * (int32_t)b[d + 2];
        acc3 += (int32_t)a[d + 3] * (int32_t)b[d + 3];
        acc0 += (int32_t)a[d + 4] * (int32_t)b[d + 4];
        acc1 += (int32_t)a[d + 5] * (int32_t)b[d + 5];
        acc2 += (int32_t)a[d + 6] * (int32_t)b[d + 6];
        acc3 += (int32_t)a[d + 7] * (int32_t)b[d + 7];
    }
    int32_t acc = (acc0 + acc1) + (acc2 + acc3);
    for (; d < dim; ++d) {
        acc += (int32_t)a[d] * (int32_t)b[d];
    }
    return acc;
}

static void insert_topk(topk_hit_t *hits, int *n_hits, int k, topk_hit_t cand) {
    if (*n_hits < k) {
        int pos = (*n_hits)++;
        hits[pos] = cand;
        while (pos > 0 && hits[pos].cos_norm > hits[pos - 1].cos_norm) {
            topk_hit_t tmp = hits[pos - 1];
            hits[pos - 1] = hits[pos];
            hits[pos] = tmp;
            --pos;
        }
    } else if (cand.cos_norm > hits[k - 1].cos_norm) {
        int pos = k - 1;
        hits[pos] = cand;
        while (pos > 0 && hits[pos].cos_norm > hits[pos - 1].cos_norm) {
            topk_hit_t tmp = hits[pos - 1];
            hits[pos - 1] = hits[pos];
            hits[pos] = tmp;
            --pos;
        }
    }
}

int main(int argc, char **argv) {
    const char *default_paths[] = {
        "data/portable/latest/vectors/asmie_rag_v1.bin",
        "../../data/portable/latest/vectors/asmie_rag_v1.bin"
    };
    const char *arag_path = NULL;
    if (argc >= 2) {
        arag_path = argv[1];
    } else if (file_exists(default_paths[0])) {
        arag_path = default_paths[0];
    } else if (file_exists(default_paths[1])) {
        arag_path = default_paths[1];
    } else {
        fprintf(stderr, "Error: could not locate asmie_rag_v1.bin; pass path as argv[1].\n");
        return 1;
    }

    const char *target_scope = (argc >= 3) ? argv[2] : "reports";
    uint64_t query_id = (argc >= 4) ? strtoull(argv[3], NULL, 10) : 341876ULL;
    int top_k = (argc >= 5) ? atoi(argv[4]) : 8;
    int bench_iters = (argc >= 6) ? atoi(argv[5]) : 50;
    if (top_k < 1) top_k = 1;
    if (top_k > MAX_TOP_K) top_k = MAX_TOP_K;
    if (bench_iters < 1) bench_iters = 1;

    /* 1. Read entire 64B-aligned binary into 64B-aligned buffer (posix_memalign) */
    FILE *fp = fopen(arag_path, "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(fp);
        return 1;
    }
    long fsize_l = ftell(fp);
    if (fsize_l < (long)(ARAG_HEADER_SIZE + 32u)) {
        fprintf(stderr, "Error: file too small (%ld bytes)\n", fsize_l);
        fclose(fp);
        return 1;
    }
    size_t fsize = (size_t)fsize_l;
    rewind(fp);

    void *raw_ptr = alloc_aligned_64(fsize);
    if (!raw_ptr) {
        fprintf(stderr, "Error: 64-byte aligned allocation failed for %zu bytes\n", fsize);
        fclose(fp);
        return 1;
    }
    uint8_t *buf = (uint8_t *)raw_ptr;
    if (fread(buf, 1, fsize, fp) != fsize) {
        fprintf(stderr, "Error: short read on %s\n", arag_path);
        free_aligned_64(buf);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    /* 2. Parse 64-byte ARAG v1 header */
    arag_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, buf, 4);
    hdr.magic[4]      = '\0';
    hdr.version       = rd_u16_le(buf + 4);
    hdr.header_size   = rd_u16_le(buf + 6);
    hdr.dim           = rd_u32_le(buf + 8);
    hdr.n_scopes      = rd_u32_le(buf + 12);
    hdr.flags         = rd_u32_le(buf + 16);
    hdr.reserved      = rd_u32_le(buf + 20);
    hdr.total_vectors = rd_u64_le(buf + 24);
    hdr.dir_offset    = rd_u64_le(buf + 32);
    hdr.data_offset   = rd_u64_le(buf + 40);
    memcpy(hdr.model_tag, buf + 48, 16);
    hdr.model_tag[16] = '\0';

    if (memcmp(hdr.magic, "ARAG", 4) != 0 || hdr.version != 1 || hdr.header_size != ARAG_HEADER_SIZE) {
        fprintf(stderr, "Error: invalid ARAG header (magic=%s ver=%u hdr_sz=%u)\n",
                hdr.magic, hdr.version, hdr.header_size);
        free_aligned_64(buf);
        return 1;
    }
    if (hdr.n_scopes == 0 || hdr.n_scopes > MAX_SCOPES) {
        fprintf(stderr, "Error: unsupported n_scopes=%u\n", hdr.n_scopes);
        free_aligned_64(buf);
        return 1;
    }

    printf("=== Boresight ARAG v1 Native ISO C99 Vector Search ===\n");
    printf("File          : %s (%.2f MiB)\n", arag_path, (double)fsize / (1024.0 * 1024.0));
    printf("Header        : magic=%s v%u | header=%u B | dim=%u | scopes=%u | flags=0x%x\n",
           hdr.magic, hdr.version, hdr.header_size, hdr.dim, hdr.n_scopes, hdr.flags);
    printf("Model tag     : \"%s\" | total_vectors=%llu | dir_off=%llu | data_off=%llu\n",
           hdr.model_tag,
           (unsigned long long)hdr.total_vectors,
           (unsigned long long)hdr.dir_offset,
           (unsigned long long)hdr.data_offset);

    /* 3. Verify trailing 32-byte SHA-256 checksum */
    size_t end_payload = fsize;
    if (hdr.flags & ARAG_FLAG_HAS_SHA256) {
        end_payload = fsize - 32u;
        double t_sha0 = now_us();
        uint8_t calc[32];
        sha256_compute(buf, end_payload, calc);
        double sha_ms = (now_us() - t_sha0) / 1000.0;
        if (memcmp(calc, buf + end_payload, 32) != 0) {
            fprintf(stderr, "Error: trailing SHA-256 mismatch!\n");
            free_aligned_64(buf);
            return 1;
        }
        printf("SHA-256 check : PASS (");
        for (int i = 0; i < 8; ++i) printf("%02x", calc[i]);
        printf("... verified in %.1f ms)\n", sha_ms);
    }

    /* 4. Parse scope directory & verify 64-byte alignment + bounds */
    arag_scope_t scopes[MAX_SCOPES];
    uint64_t sum_vecs = 0;
    int chosen_idx = -1;

    printf("\nScope Directory (all offsets verified 64-byte aligned):\n");
    printf("  %-12s %8s %10s %10s %10s %10s\n", "Scope", "Count", "ids_off", "q_off", "scales_off", "norms_off");
    printf("  %-12s %8s %10s %10s %10s %10s\n", "------------", "--------", "----------", "----------", "----------", "----------");

    for (uint32_t i = 0; i < hdr.n_scopes; ++i) {
        const uint8_t *p = buf + hdr.dir_offset + (size_t)i * ARAG_DIR_ENTRY_SIZE;
        memset(&scopes[i], 0, sizeof(arag_scope_t));
        memcpy(scopes[i].scope_name, p, 16);
        scopes[i].scope_name[16] = '\0';
        scopes[i].count          = rd_u64_le(p + 16);
        scopes[i].ids_offset     = rd_u64_le(p + 24);
        scopes[i].q_offset       = rd_u64_le(p + 32);
        scopes[i].scales_offset  = rd_u64_le(p + 40);
        scopes[i].norms_offset   = rd_u64_le(p + 48);
        scopes[i].reserved       = rd_u64_le(p + 56);

        uint64_t cnt = scopes[i].count;
        uint64_t offs[4] = {
            scopes[i].ids_offset, scopes[i].q_offset,
            scopes[i].scales_offset, scopes[i].norms_offset
        };
        uint64_t lens[4] = {
            cnt * 8ULL, cnt * (uint64_t)hdr.dim, cnt * 4ULL, cnt * 4ULL
        };
        for (int k = 0; k < 4; ++k) {
            if ((offs[k] & 63ULL) != 0ULL) {
                fprintf(stderr, "Error: scope %s array %d offset %llu not 64B aligned!\n",
                        scopes[i].scope_name, k, (unsigned long long)offs[k]);
                free_aligned_64(buf);
                return 1;
            }
            if (offs[k] < hdr.data_offset || offs[k] + lens[k] > (uint64_t)end_payload) {
                fprintf(stderr, "Error: scope %s array %d out of bounds!\n", scopes[i].scope_name, k);
                free_aligned_64(buf);
                return 1;
            }
        }
        sum_vecs += cnt;
        if (strcmp(scopes[i].scope_name, target_scope) == 0) {
            chosen_idx = (int)i;
        }
        printf("  %-12s %8llu %10llu %10llu %10llu %10llu\n",
               scopes[i].scope_name,
               (unsigned long long)cnt,
               (unsigned long long)scopes[i].ids_offset,
               (unsigned long long)scopes[i].q_offset,
               (unsigned long long)scopes[i].scales_offset,
               (unsigned long long)scopes[i].norms_offset);
    }

    if (sum_vecs != hdr.total_vectors) {
        fprintf(stderr, "Error: sum(scope.count)=%llu != total_vectors=%llu\n",
                (unsigned long long)sum_vecs, (unsigned long long)hdr.total_vectors);
        free_aligned_64(buf);
        return 1;
    }
    if (chosen_idx < 0) {
        fprintf(stderr, "Error: scope '%s' not found in ARAG directory.\n", target_scope);
        free_aligned_64(buf);
        return 1;
    }

    /* 5. Locate query vector in chosen scope (by ID or row fallback) */
    const arag_scope_t *sc = &scopes[chosen_idx];
    const uint64_t *ids_u64 = (const uint64_t *)(buf + sc->ids_offset);
    const int8_t   *q_mat   = (const int8_t *)(buf + sc->q_offset);
    const float    *scales  = (const float *)(buf + sc->scales_offset);
    const float    *norms   = (const float *)(buf + sc->norms_offset);
    const uint64_t  n       = sc->count;
    const uint32_t  dim     = hdr.dim;

    uint64_t q_row = 0;
    int found_id = 0;
    for (uint64_t i = 0; i < n; ++i) {
        if (ids_u64[i] == query_id) {
            q_row = i;
            found_id = 1;
            break;
        }
    }
    if (!found_id) {
        q_row = (query_id < n) ? query_id : 0;
    }

    const int8_t *q_vec   = q_mat + q_row * dim;
    const float   q_norm  = norms[q_row];
    const float   q_scale = scales[q_row];
    const float   inv_q_norm = (q_norm > 1e-12f) ? (1.0f / q_norm) : 0.0f;

    /* 6. Benchmark native C99 Int8 dot-product top-K search */
    topk_hit_t hits[MAX_TOP_K];
    int n_hits = 0;
    volatile float sink = 0.0f; /* prevent dead-code elimination */

    double t0 = now_us();
    for (int it = 0; it < bench_iters; ++it) {
        n_hits = 0;
        for (uint64_t i = 0; i < n; ++i) {
            int32_t dot = dot_i8_vec(q_mat + i * dim, q_vec, dim);
            float cos_n = ((float)dot * inv_q_norm) / norms[i];
            if (n_hits < top_k || cos_n > hits[top_k - 1].cos_norm) {
                topk_hit_t cand;
                cand.row_idx   = i;
                cand.id_u64    = ids_u64[i];
                cand.cos_norm  = cos_n;
                cand.cos_scale = (float)dot * q_scale * scales[i];
                insert_topk(hits, &n_hits, top_k, cand);
            }
        }
        sink += hits[0].cos_norm;
    }
    double total_us = now_us() - t0;
    double avg_us   = total_us / (double)bench_iters;
    double mvec_s   = ((double)n / avg_us); /* vectors / us == M vectors / s */
    (void)sink;

    printf("\nTop-%d Int8 Nearest Neighbors in scope '%s' (anchor id=%llu, row=%llu):\n",
           top_k, sc->scope_name,
           (unsigned long long)ids_u64[q_row],
           (unsigned long long)q_row);
    printf("  Benchmark : %.1f us/query (%.2f ms) across %d iters | %.2f M vec/s (%llu x %ud)\n\n",
           avg_us, avg_us / 1000.0, bench_iters, mvec_s, (unsigned long long)n, dim);

    printf("  Rank | Row     | ID (u64)   | cos(norm) | cos(scale) | |delta|\n");
    printf("  -----+---------+------------+-----------+------------+---------\n");
    for (int i = 0; i < n_hits; ++i) {
        float delta = fabsf(hits[i].cos_norm - hits[i].cos_scale);
        printf("  %4d | %7llu | %10llu | %9.4f | %10.4f | %.5f\n",
               i + 1,
               (unsigned long long)hits[i].row_idx,
               (unsigned long long)hits[i].id_u64,
               hits[i].cos_norm,
               hits[i].cos_scale,
               delta);
    }

    free_aligned_64(buf);
    return 0;
}
