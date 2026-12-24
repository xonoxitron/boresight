/*
 * Boresight Native C99 SIMD Int8 Vector Search Kernel (`libboresight_simd`)
 *
 * Performs zero-copy Int8 dot products directly over contiguous ARAG v1 /
 * SQLite Int8 matrices without materializing FP32 copies in RAM (5x RAM cut).
 *
 * ISA support:
 *   - x86_64: Runtime CPUID dispatch to AVX2 (16x i8->i16 + pmaddwd -> i32,
 *             4-row register-blocked so the query vector is unpacked once per
 *             4 database rows; bit-exact across full [-128, 127] int8 range).
 *   - ARM64 : NEON dotprod (`vdotq_s32`) when compiled with +dotprod, else
 *             standard ARMv8-A NEON `vmull_s8` + `vpadalq_s16`.
 *   - Other : 4-way unrolled portable ISO C99 scalar fallback.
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

#if defined(__x86_64__) || defined(_M_X64)
  #define BS_ARCH_X86_64 1
  #if defined(__GNUC__) || defined(__clang__)
    #include <immintrin.h>
    #define BS_HAS_AVX2_TARGET 1
  #endif
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define BS_ARCH_ARM64 1
  #include <arm_neon.h>
#endif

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
    const int use_norm = (norms != NULL && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;

    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_scalar(q_mat + i * (size_t)dim, q_vec, dim);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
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
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    uint32_t heap_len = 0;

    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_scalar(q_mat + i * (size_t)dim, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        bs_heap_push(heap, &heap_len, top_k, (uint32_t)i, sc);
    }
    return heap_len;
}

/* ---------------- x86_64 AVX2 Int8 Dot Kernels (Runtime Dispatched) ---------------- */

#if defined(BS_HAS_AVX2_TARGET)

__attribute__((target("avx2")))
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
__attribute__((target("avx2")))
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

__attribute__((target("avx2")))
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

__attribute__((target("avx2")))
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
    const int use_norm = (norms != NULL && q_norm > 1e-12f);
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
                out_scores[i + j] = (rn > 1e-12f) ? (((float)dots[j] * inv_q_norm) / rn) : 0.0f;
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
            out_scores[i] = (rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            out_scores[i] = (float)dot * (rs * q_scale);
        }
    }
}

__attribute__((target("avx2")))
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
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && q_norm > 1e-12f);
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
                sc = (rn > 1e-12f) ? (((float)dots[j] * inv_q_norm) / rn) : 0.0f;
            } else {
                float rs = (scales != NULL) ? scales[i + j] : 1.0f;
                sc = (float)dots[j] * (rs * q_scale);
            }
            if (heap_len < top_k || sc > heap[0].score) {
                bs_heap_push(heap, &heap_len, top_k, (uint32_t)(i + j), sc);
            }
        }
    }
    for (; i < n; ++i) {
        int32_t dot = bs_dot_i8_1row_avx2(q_mat + i * stride, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, (uint32_t)i, sc);
        }
    }
    return heap_len;
}

#endif /* BS_HAS_AVX2_TARGET */

/* ---------------- ARM64 NEON Int8 Dot Kernels ---------------- */

#if defined(BS_ARCH_ARM64)

static inline int32_t bs_dot_i8_neon(const int8_t *a, const int8_t *b, uint32_t dim) {
    int32x4_t acc0 = vdupq_n_s32(0);
    int32x4_t acc1 = vdupq_n_s32(0);
    uint32_t d = 0;
#if defined(__ARM_FEATURE_DOTPROD)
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
#else
    for (; d + 16u <= dim; d += 16u) {
        int8x16_t va = vld1q_s8(a + d);
        int8x16_t vb = vld1q_s8(b + d);
        int16x8_t p0 = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
        int16x8_t p1 = vmull_s8(vget_high_s8(va), vget_high_s8(vb));
        acc0 = vpadalq_s16(acc0, p0);
        acc1 = vpadalq_s16(acc1, p1);
    }
#endif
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
    const int use_norm = (norms != NULL && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_neon(q_mat + i * (size_t)dim, q_vec, dim);
        if (use_norm) {
            float rn = norms[i];
            out_scores[i] = (rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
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
    bs_hit_t     *heap
) {
    const int use_norm = (norms != NULL && q_norm > 1e-12f);
    const float inv_q_norm = use_norm ? (1.0f / q_norm) : 0.0f;
    uint32_t heap_len = 0;
    for (size_t i = 0; i < n; ++i) {
        int32_t dot = bs_dot_i8_neon(q_mat + i * (size_t)dim, q_vec, dim);
        float sc;
        if (use_norm) {
            float rn = norms[i];
            sc = (rn > 1e-12f) ? (((float)dot * inv_q_norm) / rn) : 0.0f;
        } else {
            float rs = (scales != NULL) ? scales[i] : 1.0f;
            sc = (float)dot * (rs * q_scale);
        }
        if (heap_len < top_k || sc > heap[0].score) {
            bs_heap_push(heap, &heap_len, top_k, (uint32_t)i, sc);
        }
    }
    return heap_len;
}

#endif /* BS_ARCH_ARM64 */

/* ---------------- Runtime Dispatch & Public C API ---------------- */

static int bs_runtime_has_avx2(void) {
#if defined(BS_HAS_AVX2_TARGET)
    return __builtin_cpu_supports("avx2") ? 1 : 0;
#else
    return 0;
#endif
}

BS_API const char *boresight_simd_isa(void) {
#if defined(BS_HAS_AVX2_TARGET)
    if (bs_runtime_has_avx2()) {
        return "avx2";
    }
    return "scalar-x86_64";
#elif defined(BS_ARCH_ARM64)
  #if defined(__ARM_FEATURE_DOTPROD)
    return "neon-dotprod";
  #else
    return "neon";
  #endif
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
#if defined(BS_HAS_AVX2_TARGET)
    if (bs_runtime_has_avx2()) {
        bs_dot_i8_all_avx2(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
        return 0;
    }
#elif defined(BS_ARCH_ARM64)
    bs_dot_i8_all_neon(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
    return 0;
#endif
    bs_dot_i8_all_scalar(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, out_scores);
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
#if defined(BS_HAS_AVX2_TARGET)
    if (bs_runtime_has_avx2()) {
        got = bs_dot_i8_topk_avx2(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, heap);
    } else {
        got = bs_dot_i8_topk_scalar(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, heap);
    }
#elif defined(BS_ARCH_ARM64)
    got = bs_dot_i8_topk_neon(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, heap);
#else
    got = bs_dot_i8_topk_scalar(q_mat, scales, norms, n, dim, q_vec, q_scale, q_norm, top_k, heap);
#endif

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
