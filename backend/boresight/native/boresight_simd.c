/*
 * Boresight Native C99 SIMD Int8 Vector Search Kernel (`libboresight_simd`)
 *
 * Performs zero-copy Int8 dot products directly over contiguous ARAG v1 /
 * SQLite Int8 matrices without materializing FP32 copies in RAM (5x RAM cut).
 *
 * ISA support:
 *   - x86_64: Runtime CPUID/XGETBV dispatch to:
 *       1) AVX-512 VNNI (`vpdpbusd` 64x i8/iter, exact signed-to-unsigned XOR
 *          0x80 bias correction, 4-row register-blocked)
 *       2) AVX2 (16x i8->i16 + pmaddwd -> i32, 4-row register-blocked;
 *          supported on GCC, Clang, and Windows MSVC `_MSC_VER`)
 *   - ARM64 : Runtime `getauxval(AT_HWCAP)` dispatch to NEON dotprod
 *             (`vdotq_s32`) on Linux ARM64 & Apple Silicon, else ARMv8-A NEON
 *             `vmull_s8` + `vpadalq_s16`.
 *   - Other : 4-way unrolled portable ISO C99 scalar fallback.
 *
 * Threading:
 *   - Optional POSIX pthread tiling automatically activates for large scopes
 *     (`n >= 65536`, override via `BORESIGHT_SIMD_THREADS`).
 */

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#if defined(_WIN32)
  #define BS_API __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
  #define BS_API __attribute__((visibility("default")))
#else
  #define BS_API
#endif

#if !defined(_WIN32) && !defined(BS_NO_PTHREADS)
  #include <pthread.h>
  #define BS_USE_PTHREADS 1
#endif

#if defined(__x86_64__) || defined(_M_X64)
  #define BS_ARCH_X86_64 1
  #if defined(__GNUC__) || defined(__clang__)
    #include <immintrin.h>
    #define BS_HAS_AVX2_TARGET 1
    #define BS_TARGET_AVX2 __attribute__((target("avx2")))
    #if (defined(__clang__) && __clang_major__ >= 8) || (!defined(__clang__) && defined(__GNUC__) && __GNUC__ >= 9)
      #define BS_HAS_AVX512VNNI_TARGET 1
      #define BS_TARGET_AVX512VNNI __attribute__((target("avx512f,avx512bw,avx512vl,avx512vnni")))
    #endif
  #elif defined(_MSC_VER)
    #include <immintrin.h>
    #include <intrin.h>
    #define BS_HAS_AVX2_TARGET 1
    #define BS_TARGET_AVX2
    #if _MSC_VER >= 1925
      #define BS_HAS_AVX512VNNI_TARGET 1
      #define BS_TARGET_AVX512VNNI
    #endif
  #endif
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define BS_ARCH_ARM64 1
  #include <arm_neon.h>
  #if defined(__linux__)
    #include <sys/auxv.h>
    #ifndef HWCAP_ASIMDDP
      #define HWCAP_ASIMDDP (1UL << 20)
    #endif
  #endif
  #if defined(__ARM_FEATURE_DOTPROD)
    #define BS_HAS_ARM_DOTPROD 1
    #define BS_TARGET_ARM_DOTPROD
  #elif defined(__linux__) && !defined(BS_NO_ARM_DOTPROD_TARGET) && (defined(__GNUC__) || defined(__clang__))
    #define BS_HAS_ARM_DOTPROD 1
    #define BS_TARGET_ARM_DOTPROD __attribute__((target("arch=armv8.2-a+dotprod")))
  #endif
#endif

#define BS_PTHREAD_MIN_N 65536u
#define BS_PTHREAD_MAX_WORKERS 8u
#define BS_PTHREAD_DEFAULT_WORKERS 4u

/* ---------------- Min-Heap Top-K Maintenance (O(log K) insert) ---------------- */

typedef struct {
    uint32_t idx;
    float    score;
} bs_hit_t;

static inline void bs_heap_sift_down(bs_hit_t *h, uint32_t k, uint32_t pos) {
    for (;;) {
        uint32_t left = (pos << 1) + 1u;
        if (left >= k) break;
        uint32_t right = left + 1u;
        uint32_t smallest = (right < k && h[right].score < h[left].score) ? right : left;
        if (h[pos].score <= h[smallest].score) break;
        bs_hit_t tmp = h[pos];
        h[pos] = h[smallest];
        h[smallest] = tmp;
        pos = smallest;
    }
}

static inline void bs_heap_push(bs_hit_t *h, uint32_t *len, uint32_t k, uint32_t idx, float score) {
    if (!isfinite(score)) {
        return;
    }
    uint32_t n = *len;
    if (n < k) {
        h[n].idx = idx;
        h[n].score = score;
        n++;
        *len = n;
        if (n == k) {
            /* Heapify once when heap reaches capacity k. */
            for (int i = (int)(k / 2u) - 1; i >= 0; --i) {
                bs_heap_sift_down(h, k, (uint32_t)i);
            }
        }
    } else if (score > h[0].score) {
        h[0].idx = idx;
        h[0].score = score;
        bs_heap_sift_down(h, k, 0u);
    }
}

static void bs_sort_hits_desc(bs_hit_t *h, uint32_t n) {
    /* Insertion sort is fast for small k; for larger k use simple heap-extract. */
    if (n <= 1u) return;
    if (n <= 64u) {
        for (uint32_t i = 1u; i < n; ++i) {
            bs_hit_t key = h[i];
            uint32_t j = i;
            while (j > 0u && h[j - 1u].score < key.score) {
                h[j] = h[j - 1u];
                --j;
            }
            h[j] = key;
        }
        return;
    }
    /* Ensure valid min-heap, then pop min to back -> descending order. */
    for (int i = (int)(n / 2u) - 1; i >= 0; --i) {
        bs_heap_sift_down(h, n, (uint32_t)i);
    }
    for (uint32_t end = n; end > 1u; --end) {
        bs_hit_t tmp = h[0];
        h[0] = h[end - 1u];
        h[end - 1u] = tmp;
        bs_heap_sift_down(h, end - 1u, 0u);
    }
}

/* ---------------- Portable C99 Scalar Int8 Dot Kernels ---------------- */

static inline int32_t bs_dot_i8_scalar(const int8_t *a, const int8_t *b, uint32_t dim) {
    int32_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    uint32_t d = 0;
    for (; d + 8u <= dim; d += 8u) {
        s0 += (int32_t)a[d]     * (int32_t)b[d];
        s1 += (int32_t)a[d + 1] * (int32_t)b[d + 1];
        s2 += (int32_t)a[d + 2] * (int32_t)b[d + 2];
        s3 += (int32_t)a[d + 3] * (int32_t)b[d + 3];
        s0 += (int32_t)a[d + 4] * (int32_t)b[d + 4];
        s1 += (int32_t)a[d + 5] * (int32_t)b[d + 5];
        s2 += (int32_t)a[d + 6] * (int32_t)b[d + 6];
        s3 += (int32_t)a[d + 7] * (int32_t)b[d + 7];
    }
    int32_t acc = (s0 + s1) + (s2 + s3);
    for (; d < dim; ++d) {
        acc += (int32_t)a[d] * (int32_t)b[d];
    }
    return acc;
}

static void bs_dot_i8_all_scalar(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;

    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_scalar(q_mat + i * (size_t)dim, q_vec, dim);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            out_scores[i] = (float)dot * (rs * q_scale);
        }
    }
}

static uint32_t bs_dot_i8_topk_scalar(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t      idx_offset,
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    uint32_t heap_len = 0;

    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_scalar(q_mat + i * (size_t)dim, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (!isfinite(sc)) {
            continue;
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)i, sc);
        }
    }
    return heap_len;
}

/* ---------------- x86_64 AVX2 Int8 Dot Kernels (Runtime Dispatched) ---------------- */

#if defined(BS_HAS_AVX2_TARGET)

BS_TARGET_AVX2
static inline int32_t bs_hsum256_epi32(__m256i v) {
    __m128i lo = _mm256_castsi256_si128(v);
    __m128i hi = _mm256_extracti128_si256(v, 1);
    __m128i s  = _mm_add_epi32(lo, hi);
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(1, 0, 3, 2)));
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(2, 3, 0, 1)));
    return _mm_cvtsi128_si32(s);
}

/*
 * Exact 4-row AVX2 signed Int8 dot product:
 * Unpacks q_vec (16 bytes -> 16 int16) once per iteration and shares across
 * 4 consecutive database rows using `_mm256_madd_epi16` (exact for [-128,127]).
 */
BS_TARGET_AVX2
static inline void bs_dot_i8_4rows_avx2(
    const int8_t *r0,
    const int8_t *r1,
    const int8_t *r2,
    const int8_t *r3,
    const int8_t *q,
    uint32_t      dim,
    int32_t       out[4]
) {
    __m256i acc0 = _mm256_setzero_si256();
    __m256i acc1 = _mm256_setzero_si256();
    __m256i acc2 = _mm256_setzero_si256();
    __m256i acc3 = _mm256_setzero_si256();

    uint32_t d = 0;
    for (; d + 16u <= dim; d += 16u) {
        __m256i q16 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(q + d)));

        __m256i a0 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r0 + d)));
        __m256i a1 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r1 + d)));
        __m256i a2 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r2 + d)));
        __m256i a3 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r3 + d)));

        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(a0, q16));
        acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(a1, q16));
        acc2 = _mm256_add_epi32(acc2, _mm256_madd_epi16(a2, q16));
        acc3 = _mm256_add_epi32(acc3, _mm256_madd_epi16(a3, q16));
    }

    int32_t s0 = bs_hsum256_epi32(acc0);
    int32_t s1 = bs_hsum256_epi32(acc1);
    int32_t s2 = bs_hsum256_epi32(acc2);
    int32_t s3 = bs_hsum256_epi32(acc3);

    for (; d < dim; ++d) {
        int32_t qv = (int32_t)q[d];
        s0 += (int32_t)r0[d] * qv;
        s1 += (int32_t)r1[d] * qv;
        s2 += (int32_t)r2[d] * qv;
        s3 += (int32_t)r3[d] * qv;
    }
    out[0] = s0;
    out[1] = s1;
    out[2] = s2;
    out[3] = s3;
}

BS_TARGET_AVX2
static inline int32_t bs_dot_i8_1row_avx2(const int8_t *r, const int8_t *q, uint32_t dim) {
    __m256i acc0 = _mm256_setzero_si256();
    __m256i acc1 = _mm256_setzero_si256();
    uint32_t d = 0;
    for (; d + 32u <= dim; d += 32u) {
        __m256i a0 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r + d)));
        __m256i q0 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(q + d)));
        __m256i a1 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r + d + 16)));
        __m256i q1 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(q + d + 16)));
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(a0, q0));
        acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(a1, q1));
    }
    for (; d + 16u <= dim; d += 16u) {
        __m256i a0 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(r + d)));
        __m256i q0 = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)(q + d)));
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(a0, q0));
    }
    int32_t s = bs_hsum256_epi32(_mm256_add_epi32(acc0, acc1));
    for (; d < dim; ++d) {
        s += (int32_t)r[d] * (int32_t)q[d];
    }
    return s;
}

BS_TARGET_AVX2
static void bs_dot_i8_all_avx2(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    const size_t stride = (size_t)dim;
    size_t i = 0;

    for (; i + 4u <= n; i += 4u) {
        int32_t dots[4];
        const int8_t *base = q_mat + i * stride;
        bs_dot_i8_4rows_avx2(base, base + stride, base + 2u * stride, base + 3u * stride, q_vec, dim, dots);
        if (use_norm) {
            for (size_t j = 0; j < 4u; ++j) {
                float rn = norms[i + j];
                out_scores[i + j] = (isfinite(rn) && rn > 1e-12f) ? (((float)dots[j] * inv_q_norm) / rn) : 0.0f;
            }
        } else if (scales != NULL) {
            out_scores[i]     = (float)dots[0] * (scales[i]     * q_scale);
            out_scores[i + 1] = (float)dots[1] * (scales[i + 1] * q_scale);
            out_scores[i + 2] = (float)dots[2] * (scales[i + 2] * q_scale);
            out_scores[i + 3] = (float)dots[3] * (scales[i + 3] * q_scale);
        } else {
            out_scores[i]     = (float)dots[0] * q_scale;
            out_scores[i + 1] = (float)dots[1] * q_scale;
            out_scores[i + 2] = (float)dots[2] * q_scale;
            out_scores[i + 3] = (float)dots[3] * q_scale;
        }
    }
    for (; i < n; ++i) {
        int32_t dot = bs_dot_i8_1row_avx2(q_mat + i * stride, q_vec, dim);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            out_scores[i] = (float)dot * (rs * q_scale);
        }
    }
}

BS_TARGET_AVX2
static uint32_t bs_dot_i8_topk_avx2(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t      idx_offset,
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    const size_t stride = (size_t)dim;
    uint32_t heap_len = 0;
    size_t i = 0;

    for (; i + 4u <= n; i += 4u) {
        int32_t dots[4];
        const int8_t *base = q_mat + i * stride;
        bs_dot_i8_4rows_avx2(base, base + stride, base + 2u * stride, base + 3u * stride, q_vec, dim, dots);
        for (size_t j = 0; j < 4u; ++j) {
            float sc;
            if (use_norm) {
                float rn = norms[i + j];
                sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dots[j] * inv_q_norm) / rn) : 0.0f;
            } else {
                float rs = (scales != NULL) ? scales[i + j] : 1.0f;
                sc = (float)dots[j] * (rs * q_scale);
            }
            if (!isfinite(sc)) {
                continue;
            }
            if (heap_len < top_k || sc > heap[0].score) {
                bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)(i + j), sc);
            }
        }
    }
    for (; i < n; ++i) {
        int32_t dot = bs_dot_i8_1row_avx2(q_mat + i * stride, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (!isfinite(sc)) {
            continue;
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)i, sc);
        }
    }
    return heap_len;
}

#endif /* BS_HAS_AVX2_TARGET */

/* ---------------- x86_64 AVX-512 VNNI Int8 Dot Kernels (Runtime Dispatched) ---------------- */

#if defined(BS_HAS_AVX512VNNI_TARGET)

BS_TARGET_AVX512VNNI
static inline int32_t bs_hsum512_epi32(__m512i v) {
    __m256i lo256 = _mm512_castsi512_si256(v);
    __m256i hi256 = _mm512_extracti64x4_epi64(v, 1);
    __m256i s256  = _mm256_add_epi32(lo256, hi256);
    __m128i lo128 = _mm256_castsi256_si128(s256);
    __m128i hi128 = _mm256_extracti128_si256(s256, 1);
    __m128i s128  = _mm_add_epi32(lo128, hi128);
    s128 = _mm_add_epi32(s128, _mm_shuffle_epi32(s128, _MM_SHUFFLE(1, 0, 3, 2)));
    s128 = _mm_add_epi32(s128, _mm_shuffle_epi32(s128, _MM_SHUFFLE(2, 3, 0, 1)));
    return _mm_cvtsi128_si32(s128);
}

/*
 * Exact 4-row AVX-512 VNNI signed Int8 dot product:
 * Uses `u = r ^ 0x80` (= r + 128 in u8), accumulates `vpdpbusd(acc, u, q)`
 * across 64 elements per instruction, then subtracts precomputed `128 * sum(q)`.
 * Bit-exact across full [-128, 127] int8 range with zero 16-bit saturation.
 */
BS_TARGET_AVX512VNNI
static inline void bs_dot_i8_4rows_avx512vnni(
    const int8_t *r0,
    const int8_t *r1,
    const int8_t *r2,
    const int8_t *r3,
    const int8_t *q,
    uint32_t      dim,
    int32_t       q_bias,
    int32_t       out[4]
) {
    __m512i acc0 = _mm512_setzero_si512();
    __m512i acc1 = _mm512_setzero_si512();
    __m512i acc2 = _mm512_setzero_si512();
    __m512i acc3 = _mm512_setzero_si512();
    const __m512i sign_flip = _mm512_set1_epi8((char)0x80);

    uint32_t d = 0;
    for (; d + 64u <= dim; d += 64u) {
        __m512i qv = _mm512_loadu_si512((const void *)(q + d));
        __m512i u0 = _mm512_xor_si512(_mm512_loadu_si512((const void *)(r0 + d)), sign_flip);
        __m512i u1 = _mm512_xor_si512(_mm512_loadu_si512((const void *)(r1 + d)), sign_flip);
        __m512i u2 = _mm512_xor_si512(_mm512_loadu_si512((const void *)(r2 + d)), sign_flip);
        __m512i u3 = _mm512_xor_si512(_mm512_loadu_si512((const void *)(r3 + d)), sign_flip);

        acc0 = _mm512_dpbusd_epi32(acc0, u0, qv);
        acc1 = _mm512_dpbusd_epi32(acc1, u1, qv);
        acc2 = _mm512_dpbusd_epi32(acc2, u2, qv);
        acc3 = _mm512_dpbusd_epi32(acc3, u3, qv);
    }

    int32_t s0 = bs_hsum512_epi32(acc0) - q_bias;
    int32_t s1 = bs_hsum512_epi32(acc1) - q_bias;
    int32_t s2 = bs_hsum512_epi32(acc2) - q_bias;
    int32_t s3 = bs_hsum512_epi32(acc3) - q_bias;

    for (; d < dim; ++d) {
        int32_t qv = (int32_t)q[d];
        s0 += (int32_t)r0[d] * qv;
        s1 += (int32_t)r1[d] * qv;
        s2 += (int32_t)r2[d] * qv;
        s3 += (int32_t)r3[d] * qv;
    }
    out[0] = s0;
    out[1] = s1;
    out[2] = s2;
    out[3] = s3;
}

BS_TARGET_AVX512VNNI
static inline int32_t bs_dot_i8_1row_avx512vnni(
    const int8_t *r,
    const int8_t *q,
    uint32_t      dim,
    int32_t       q_bias
) {
    __m512i acc = _mm512_setzero_si512();
    const __m512i sign_flip = _mm512_set1_epi8((char)0x80);
    uint32_t d = 0;
    for (; d + 64u <= dim; d += 64u) {
        __m512i qv = _mm512_loadu_si512((const void *)(q + d));
        __m512i uv = _mm512_xor_si512(_mm512_loadu_si512((const void *)(r + d)), sign_flip);
        acc = _mm512_dpbusd_epi32(acc, uv, qv);
    }
    int32_t s = bs_hsum512_epi32(acc) - q_bias;
    for (; d < dim; ++d) {
        s += (int32_t)r[d] * (int32_t)q[d];
    }
    return s;
}

BS_TARGET_AVX512VNNI
static void bs_dot_i8_all_avx512vnni(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    const size_t stride = (size_t)dim;
    const uint32_t dim_vec = dim & ~63u;
    int32_t q_sum = 0;
    for (uint32_t d = 0; d < dim_vec; ++d) {
        q_sum += (int32_t)q_vec[d];
    }
    const int32_t q_bias = q_sum * 128;

    size_t i = 0;
    for (; i + 4u <= n; i += 4u) {
        int32_t dots[4];
        const int8_t *base = q_mat + i * stride;
        bs_dot_i8_4rows_avx512vnni(
            base, base + stride, base + 2u * stride, base + 3u * stride,
            q_vec, dim, q_bias, dots
        );
        if (use_norm) {
            for (size_t j = 0; j < 4u; ++j) {
                float rn = norms[i + j];
                out_scores[i + j] = (isfinite(rn) && rn > 1e-12f) ? (((float)dots[j] * inv_q_norm) / rn) : 0.0f;
            }
        } else if (scales != NULL) {
            out_scores[i]     = (float)dots[0] * (scales[i]     * q_scale);
            out_scores[i + 1] = (float)dots[1] * (scales[i + 1] * q_scale);
            out_scores[i + 2] = (float)dots[2] * (scales[i + 2] * q_scale);
            out_scores[i + 3] = (float)dots[3] * (scales[i + 3] * q_scale);
        } else {
            out_scores[i]     = (float)dots[0] * q_scale;
            out_scores[i + 1] = (float)dots[1] * q_scale;
            out_scores[i + 2] = (float)dots[2] * q_scale;
            out_scores[i + 3] = (float)dots[3] * q_scale;
        }
    }
    for (; i < n; ++i) {
        int32_t dot = bs_dot_i8_1row_avx512vnni(q_mat + i * stride, q_vec, dim, q_bias);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            out_scores[i] = (float)dot * (rs * q_scale);
        }
    }
}

BS_TARGET_AVX512VNNI
static uint32_t bs_dot_i8_topk_avx512vnni(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t      idx_offset,
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    const size_t stride = (size_t)dim;
    const uint32_t dim_vec = dim & ~63u;
    int32_t q_sum = 0;
    for (uint32_t d = 0; d < dim_vec; ++d) {
        q_sum += (int32_t)q_vec[d];
    }
    const int32_t q_bias = q_sum * 128;

    uint32_t heap_len = 0;
    size_t i = 0;
    for (; i + 4u <= n; i += 4u) {
        int32_t dots[4];
        const int8_t *base = q_mat + i * stride;
        bs_dot_i8_4rows_avx512vnni(
            base, base + stride, base + 2u * stride, base + 3u * stride,
            q_vec, dim, q_bias, dots
        );
        for (size_t j = 0; j < 4u; ++j) {
            float sc;
            if (use_norm) {
                float rn = norms[i + j];
                sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dots[j] * inv_q_norm) / rn) : 0.0f;
            } else {
                float rs = (scales != NULL) ? scales[i + j] : 1.0f;
                sc = (float)dots[j] * (rs * q_scale);
            }
            if (!isfinite(sc)) {
                continue;
            }
            if (heap_len < top_k || sc > heap[0].score) {
                bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)(i + j), sc);
            }
        }
    }
    for (; i < n; ++i) {
        int32_t dot = bs_dot_i8_1row_avx512vnni(q_mat + i * stride, q_vec, dim, q_bias);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (!isfinite(sc)) {
            continue;
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)i, sc);
        }
    }
    return heap_len;
}

#endif /* BS_HAS_AVX512VNNI_TARGET */

/* ---------------- ARM64 NEON & Runtime Dotprod Int8 Kernels ---------------- */

#if defined(BS_ARCH_ARM64)

static inline int32_t bs_dot_i8_neon_base(const int8_t *a, const int8_t *b, uint32_t dim) {
    int32x4_t acc0 = vdupq_n_s32(0);
    int32x4_t acc1 = vdupq_n_s32(0);
    uint32_t d = 0;
    for (; d + 16u <= dim; d += 16u) {
        int8x16_t va = vld1q_s8(a + d);
        int8x16_t vb = vld1q_s8(b + d);
        int16x8_t p0 = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
        int16x8_t p1 = vmull_s8(vget_high_s8(va), vget_high_s8(vb));
        acc0 = vpadalq_s16(acc0, p0);
        acc1 = vpadalq_s16(acc1, p1);
    }
    int32_t sum = vaddvq_s32(vaddq_s32(acc0, acc1));
    for (; d < dim; ++d) {
        sum += (int32_t)a[d] * (int32_t)b[d];
    }
    return sum;
}

static void bs_dot_i8_all_neon(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_neon_base(q_mat + i * (size_t)dim, q_vec, dim);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            out_scores[i] = (float)dot * (rs * q_scale);
        }
    }
}

static uint32_t bs_dot_i8_topk_neon(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t      idx_offset,
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    uint32_t heap_len = 0;
    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_neon_base(q_mat + i * (size_t)dim, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (!isfinite(sc)) {
            continue;
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)i, sc);
        }
    }
    return heap_len;
}

#if defined(BS_HAS_ARM_DOTPROD)

BS_TARGET_ARM_DOTPROD
static inline int32_t bs_dot_i8_neon_dotprod(const int8_t *a, const int8_t *b, uint32_t dim) {
    int32x4_t acc0 = vdupq_n_s32(0);
    int32x4_t acc1 = vdupq_n_s32(0);
    uint32_t d = 0;
    for (; d + 32u <= dim; d += 32u) {
        int8x16_t va0 = vld1q_s8(a + d);
        int8x16_t vb0 = vld1q_s8(b + d);
        int8x16_t va1 = vld1q_s8(a + d + 16);
        int8x16_t vb1 = vld1q_s8(b + d + 16);
        acc0 = vdotq_s32(acc0, va0, vb0);
        acc1 = vdotq_s32(acc1, va1, vb1);
    }
    for (; d + 16u <= dim; d += 16u) {
        acc0 = vdotq_s32(acc0, vld1q_s8(a + d), vld1q_s8(b + d));
    }
    int32_t sum = vaddvq_s32(vaddq_s32(acc0, acc1));
    for (; d < dim; ++d) {
        sum += (int32_t)a[d] * (int32_t)b[d];
    }
    return sum;
}

BS_TARGET_ARM_DOTPROD
static void bs_dot_i8_all_neon_dotprod(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_neon_dotprod(q_mat + i * (size_t)dim, q_vec, dim);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            out_scores[i] = (float)dot * (rs * q_scale);
        }
    }
}

BS_TARGET_ARM_DOTPROD
static uint32_t bs_dot_i8_topk_neon_dotprod(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t      idx_offset,
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && isfinite(q_norm) && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    uint32_t heap_len = 0;
    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_neon_dotprod(q_mat + i * (size_t)dim, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (isfinite(rn) && rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (!isfinite(sc)) {
            continue;
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, idx_offset + (uint32_t)i, sc);
        }
    }
    return heap_len;
}

#endif /* BS_HAS_ARM_DOTPROD */

#endif /* BS_ARCH_ARM64 */

/* ---------------- Runtime Feature Detection ---------------- */

#if defined(BS_ARCH_X86_64)
static int bs_detect_x86_features(void) {
    static int cached = 0;
    if (cached != 0) {
        return cached;
    }
    int flags = 1; /* bit 0 = initialized */
#if defined(_MSC_VER)
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 0);
    if (regs[0] >= 7) {
        __cpuid(regs, 1);
        int has_osxsave = (regs[2] & (1 << 27)) != 0;
        int has_avx     = (regs[2] & (1 << 28)) != 0;
        if (has_osxsave && has_avx) {
            unsigned long long xcr0 = _xgetbv(0);
            if ((xcr0 & 0x6ULL) == 0x6ULL) {
                __cpuidex(regs, 7, 0);
                if ((regs[1] & (1 << 5)) != 0) {
                    flags |= 2; /* AVX2 */
                }
                if ((xcr0 & 0xE6ULL) == 0xE6ULL) {
                    int has_f    = (regs[1] & (1 << 16)) != 0;
                    int has_bw   = (regs[1] & (1 << 30)) != 0;
                    int has_vl   = (regs[1] & (1 << 31)) != 0;
                    int has_vnni = (regs[2] & (1 << 11)) != 0;
                    if (has_f && has_bw && has_vl && has_vnni) {
                        flags |= 4; /* AVX-512 VNNI */
                    }
                }
            }
        }
    }
#elif defined(__GNUC__) || defined(__clang__)
    if (__builtin_cpu_supports("avx2")) {
        flags |= 2;
    }
  #if defined(BS_HAS_AVX512VNNI_TARGET)
    if (__builtin_cpu_supports("avx512f") &&
        __builtin_cpu_supports("avx512bw") &&
        __builtin_cpu_supports("avx512vl") &&
        __builtin_cpu_supports("avx512vnni")) {
        flags |= 4;
    }
  #endif
#endif
    cached = flags;
    return flags;
}
#endif /* BS_ARCH_X86_64 */

static int bs_runtime_has_avx512vnni(void) {
#if defined(BS_HAS_AVX512VNNI_TARGET)
    return (bs_detect_x86_features() & 4) != 0 ? 1 : 0;
#else
    return 0;
#endif
}

static int bs_runtime_has_avx2(void) {
#if defined(BS_HAS_AVX2_TARGET)
    return (bs_detect_x86_features() & 2) != 0 ? 1 : 0;
#else
    return 0;
#endif
}

#if defined(BS_ARCH_ARM64)
static int bs_runtime_has_arm_dotprod(void) {
#if defined(BS_HAS_ARM_DOTPROD)
  #if defined(__linux__)
    static int cached = -1;
    if (cached < 0) {
        unsigned long hwcap = getauxval(AT_HWCAP);
        cached = (hwcap & HWCAP_ASIMDDP) ? 1 : 0;
    }
    return cached;
  #else
    return 1;
  #endif
#else
    return 0;
#endif
}
#endif

/* ---------------- Single-Slice ISA Dispatch Helpers ---------------- */

static void bs_dispatch_all_slice(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
#if defined(BS_HAS_AVX512VNNI_TARGET)
    if (bs_runtime_has_avx512vnni()) {
        bs_dot_i8_all_avx512vnni(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
        return;
    }
#endif
#if defined(BS_HAS_AVX2_TARGET)
    if (bs_runtime_has_avx2()) {
        bs_dot_i8_all_avx2(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
        return;
    }
#elif defined(BS_ARCH_ARM64)
  #if defined(BS_HAS_ARM_DOTPROD)
    if (bs_runtime_has_arm_dotprod()) {
        bs_dot_i8_all_neon_dotprod(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
        return;
    }
  #endif
    bs_dot_i8_all_neon(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
    return;
#endif
    bs_dot_i8_all_scalar(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
}

static uint32_t bs_dispatch_topk_slice(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t      idx_offset,
    bs_hit_t     *heap
) {
#if defined(BS_HAS_AVX512VNNI_TARGET)
    if (bs_runtime_has_avx512vnni()) {
        return bs_dot_i8_topk_avx512vnni(
            q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, idx_offset, heap
        );
    }
#endif
#if defined(BS_HAS_AVX2_TARGET)
    if (bs_runtime_has_avx2()) {
        return bs_dot_i8_topk_avx2(
            q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, idx_offset, heap
        );
    }
#elif defined(BS_ARCH_ARM64)
  #if defined(BS_HAS_ARM_DOTPROD)
    if (bs_runtime_has_arm_dotprod()) {
        return bs_dot_i8_topk_neon_dotprod(
            q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, idx_offset, heap
        );
    }
  #endif
    return bs_dot_i8_topk_neon(
        q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, idx_offset, heap
    );
#endif
    return bs_dot_i8_topk_scalar(
        q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, idx_offset, heap
    );
}

/* ---------------- Optional POSIX Pthread Tiling (n >= 65536) ---------------- */

#if defined(BS_USE_PTHREADS)

static uint32_t bs_simd_thread_count(size_t n) {
    if (n < BS_PTHREAD_MIN_N) {
        return 1u;
    }
    uint32_t wanted = BS_PTHREAD_DEFAULT_WORKERS;
    const char *env = getenv("BORESIGHT_SIMD_THREADS");
    if (env && env[0] != '\0') {
        long v = strtol(env, NULL, 10);
        if (v <= 1L) {
            return 1u;
        }
        if (v > (long)BS_PTHREAD_MAX_WORKERS) {
            v = (long)BS_PTHREAD_MAX_WORKERS;
        }
        wanted = (uint32_t)v;
    }
    size_t max_useful = n / 16384u;
    if (max_useful < 1u) max_useful = 1u;
    if ((size_t)wanted > max_useful) {
        wanted = (uint32_t)max_useful;
    }
    if (wanted > BS_PTHREAD_MAX_WORKERS) {
        wanted = BS_PTHREAD_MAX_WORKERS;
    }
    return wanted;
}

typedef struct {
    const int8_t *q_mat;
    const float  *scales;
    const float  *norms;
    size_t        count;
    uint32_t      dim;
    const int8_t *q_vec;
    float         q_scale;
    float         q_norm;
    float        *out_scores;
} bs_all_task_t;

static void *bs_all_worker(void *arg) {
    bs_all_task_t *t = (bs_all_task_t *)arg;
    bs_dispatch_all_slice(
        t->q_mat, t->scales, t->norms, t->count, t->dim,
        t->q_vec, t->q_scale, t->q_norm, t->out_scores
    );
    return NULL;
}

typedef struct {
    const int8_t *q_mat;
    const float  *scales;
    const float  *norms;
    size_t        count;
    uint32_t      dim;
    const int8_t *q_vec;
    float         q_scale;
    float         q_norm;
    uint32_t      top_k;
    uint32_t      idx_offset;
    bs_hit_t     *heap;
    uint32_t      got;
} bs_topk_task_t;

static void *bs_topk_worker(void *arg) {
    bs_topk_task_t *t = (bs_topk_task_t *)arg;
    t->got = bs_dispatch_topk_slice(
        t->q_mat, t->scales, t->norms, t->count, t->dim,
        t->q_vec, t->q_scale, t->q_norm, t->top_k, t->idx_offset, t->heap
    );
    return NULL;
}

#endif /* BS_USE_PTHREADS */

/* ---------------- Public C API ---------------- */

BS_API const char *boresight_simd_isa(void) {
#if defined(BS_HAS_AVX512VNNI_TARGET)
    if (bs_runtime_has_avx512vnni()) {
        return "avx512vnni";
    }
#endif
#if defined(BS_HAS_AVX2_TARGET)
    if (bs_runtime_has_avx2()) {
        return "avx2";
    }
    return "scalar-x86_64";
#elif defined(BS_ARCH_ARM64)
  #if defined(BS_HAS_ARM_DOTPROD)
    if (bs_runtime_has_arm_dotprod()) {
        return "neon-dotprod";
    }
  #endif
    return "neon";
#else
    return "scalar";
#endif
}

BS_API int boresight_dot_i8_all(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    float        *out_scores
) {
    if (!q_mat || !q_vec || !out_scores || dim == 0u) {
        return -1;
    }
    if (n == 0u) {
        return 0;
    }

#if defined(BS_USE_PTHREADS)
    uint32_t n_threads = bs_simd_thread_count(n);
    if (n_threads > 1u) {
        pthread_t threads[BS_PTHREAD_MAX_WORKERS];
        int spawned[BS_PTHREAD_MAX_WORKERS];
        bs_all_task_t tasks[BS_PTHREAD_MAX_WORKERS];
        size_t stride = (size_t)dim;
        size_t base_chunk = ((n / (size_t)n_threads) + 3u) & ~(size_t)3u;
        size_t start = 0u;
        uint32_t active = 0u;

        for (uint32_t t = 0u; t < n_threads && start < n; ++t) {
            size_t end = (t + 1u == n_threads) ? n : (start + base_chunk);
            if (end > n) end = n;
            tasks[active].q_mat = q_mat + start * stride;
            tasks[active].scales = scales ? (scales + start) : NULL;
            tasks[active].norms = norms ? (norms + start) : NULL;
            tasks[active].count = end - start;
            tasks[active].dim = dim;
            tasks[active].q_vec = q_vec;
            tasks[active].q_scale = q_scale;
            tasks[active].q_norm = q_norm;
            tasks[active].out_scores = out_scores + start;
            spawned[active] = 0;
            start = end;
            active++;
        }

        for (uint32_t t = 1u; t < active; ++t) {
            if (pthread_create(&threads[t], NULL, bs_all_worker, &tasks[t]) == 0) {
                spawned[t] = 1;
            }
        }
        bs_all_worker(&tasks[0]);
        for (uint32_t t = 1u; t < active; ++t) {
            if (spawned[t]) {
                pthread_join(threads[t], NULL);
            } else {
                bs_all_worker(&tasks[t]);
            }
        }
        return 0;
    }
#endif

    bs_dispatch_all_slice(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
    return 0;
}

BS_API int boresight_dot_i8_topk(
    const int8_t *q_mat,
    const float  *scales,
    const float  *norms,
    size_t        n,
    uint32_t      dim,
    const int8_t *q_vec,
    float         q_scale,
    float         q_norm,
    uint32_t      top_k,
    uint32_t     *out_idx,
    float        *out_scores
) {
    if (!q_mat || !q_vec || !out_idx || !out_scores || dim == 0u) {
        return -1;
    }
    if (n == 0u || top_k == 0u) {
        return 0;
    }
    if ((size_t)top_k > n) {
        top_k = (uint32_t)n;
    }

    bs_hit_t stack_heap[256];
    bs_hit_t *heap = (top_k <= 256u) ? stack_heap : (bs_hit_t *)malloc((size_t)top_k * sizeof(bs_hit_t));
    if (!heap) {
        return -2;
    }

    uint32_t got = 0u;

#if defined(BS_USE_PTHREADS)
    uint32_t n_threads = bs_simd_thread_count(n);
    if (n_threads > 1u && n <= (size_t)UINT32_MAX) {
        bs_hit_t *worker_heaps = (bs_hit_t *)malloc((size_t)n_threads * (size_t)top_k * sizeof(bs_hit_t));
        if (worker_heaps != NULL) {
            pthread_t threads[BS_PTHREAD_MAX_WORKERS];
            int spawned[BS_PTHREAD_MAX_WORKERS];
            bs_topk_task_t tasks[BS_PTHREAD_MAX_WORKERS];
            size_t stride = (size_t)dim;
            size_t base_chunk = ((n / (size_t)n_threads) + 3u) & ~(size_t)3u;
            size_t start = 0u;
            uint32_t active = 0u;

            for (uint32_t t = 0u; t < n_threads && start < n; ++t) {
                size_t end = (t + 1u == n_threads) ? n : (start + base_chunk);
                if (end > n) end = n;
                tasks[active].q_mat = q_mat + start * stride;
                tasks[active].scales = scales ? (scales + start) : NULL;
                tasks[active].norms = norms ? (norms + start) : NULL;
                tasks[active].count = end - start;
                tasks[active].dim = dim;
                tasks[active].q_vec = q_vec;
                tasks[active].q_scale = q_scale;
                tasks[active].q_norm = q_norm;
                tasks[active].top_k = top_k;
                tasks[active].idx_offset = (uint32_t)start;
                tasks[active].heap = worker_heaps + (size_t)active * (size_t)top_k;
                tasks[active].got = 0u;
                spawned[active] = 0;
                start = end;
                active++;
            }

            for (uint32_t t = 1u; t < active; ++t) {
                if (pthread_create(&threads[t], NULL, bs_topk_worker, &tasks[t]) == 0) {
                    spawned[t] = 1;
                }
            }
            bs_topk_worker(&tasks[0]);
            for (uint32_t t = 1u; t < active; ++t) {
                if (spawned[t]) {
                    pthread_join(threads[t], NULL);
                } else {
                    bs_topk_worker(&tasks[t]);
                }
            }

            /* Merge per-worker min-heaps into final top-k heap. */
            for (uint32_t t = 0u; t < active; ++t) {
                bs_hit_t *wh = tasks[t].heap;
                uint32_t wgot = tasks[t].got;
                for (uint32_t j = 0u; j < wgot; ++j) {
                    bs_heap_push(heap, &got, top_k, wh[j].idx, wh[j].score);
                }
            }
            free(worker_heaps);

            bs_sort_hits_desc(heap, got);
            for (uint32_t i = 0u; i < got; ++i) {
                out_idx[i] = heap[i].idx;
                out_scores[i] = heap[i].score;
            }
            if (heap != stack_heap) {
                free(heap);
            }
            return (int)got;
        }
    }
#endif

    got = bs_dispatch_topk_slice(
        q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, 0u, heap
    );

    bs_sort_hits_desc(heap, got);
    for (uint32_t i = 0u; i < got; ++i) {
        out_idx[i] = heap[i].idx;
        out_scores[i] = heap[i].score;
    }

    if (heap != stack_heap) {
        free(heap);
    }
    return (int)got;
}
