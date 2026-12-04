/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Hardware-accelerated and optimized x86-64 SHA-256 & SHA-512 compression kernels:
   - SHA-256: Hardware SHA-NI (sha256rnds2 / sha256msg1 / sha256msg2) dispatched
     at compile time (-msha) or runtime via CPUID (asm_x64_cpuid.inc), with an
     8-round-unrolled bswap32 baseline fallback.
   - SHA-512: AVX2 vectorized message schedule + 8-round-unrolled compression
     (L5+ or -mavx2), with an 8-round-unrolled bswap64 baseline fallback (L2+).
   All routines are strictly constant-time (zero secret-dependent branches or
   memory accesses) and require zero external headers (<immintrin.h> not used). */

#ifndef _UECC_ASM_X64_SHA_H_
#define _UECC_ASM_X64_SHA_H_

#if (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
    (uECC_X64_ASM || uECC_X25519_X64_ASM) && (uECC_OPTIMIZATION_LEVEL >= 2)

/* ============================================================================
   SHA-256: Hardware SHA-NI + 8-round-unrolled baseline
   ============================================================================ */

#if uECC_SUPPORTS_SHA256

#if uECC_X64_CAN_SHA
/* Hardware SHA-NI SHA-256 compression (3-iteration 16-round loop; < 4095-char ISO C99 literal). */
uECC_MAYBE_UNUSED uECC_X64_TARGET_SHA
static void x64_sha256_compress_shani(uint32_t state[8],
                                      const uint8_t block[64],
                                      const uint32_t k_tbl[64]) {
    static const uint8_t bswap32_mask[16] __attribute__((aligned(16))) = {
        3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12
    };
    const uint32_t *kp = k_tbl + 4u;
    uint32_t cnt = 3u;
#define X64_SHA256_RNDS4(KOFF, M0, M1, M2, M3, DO_MSG1, DO_MSG2) \
    "movdqu " #KOFF "(%[kp]), %%xmm0\n\t" \
    "paddd " M0 ", %%xmm0\n\t" \
    "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" \
    DO_MSG1 \
    "pshufd $0x0E, %%xmm0, %%xmm0\n\t" \
    "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t" \
    DO_MSG2

#define X64_SHA256_M1(M_CUR, M_NEXT) "sha256msg1 " M_NEXT ", " M_CUR "\n\t"
#define X64_SHA256_M2(M_CUR, M_P2, M_P3) \
    "movdqa " M_P3 ", %%xmm9\n\t" \
    "palignr $4, " M_P2 ", %%xmm9\n\t" \
    "paddd %%xmm9, " M_CUR "\n\t" \
    "sha256msg2 " M_P3 ", " M_CUR "\n\t"

    __asm__ volatile (
        /* Load state[0..7] -> xmm1 = [A, B, E, F], xmm2 = [C, D, G, H] (MSB..LSB). */
        "movdqu 0(%[st]), %%xmm3\n\t"
        "movdqu 16(%[st]), %%xmm4\n\t"
        "pshufd $0x1B, %%xmm3, %%xmm3\n\t"
        "pshufd $0x1B, %%xmm4, %%xmm4\n\t"
        "movdqa %%xmm4, %%xmm1\n\t"
        "punpckhqdq %%xmm3, %%xmm1\n\t"
        "movdqa %%xmm4, %%xmm2\n\t"
        "punpcklqdq %%xmm3, %%xmm2\n\t"
        "movdqa %%xmm1, %%xmm10\n\t"
        "movdqa %%xmm2, %%xmm11\n\t"

        /* Load and byte-swap 64-byte message block into xmm5..xmm8. */
        "movdqa (%[shuf]), %%xmm12\n\t"
        "movdqu 0(%[blk]), %%xmm5\n\t"
        "movdqu 16(%[blk]), %%xmm6\n\t"
        "movdqu 32(%[blk]), %%xmm7\n\t"
        "movdqu 48(%[blk]), %%xmm8\n\t"
        "pshufb %%xmm12, %%xmm5\n\t"
        "pshufb %%xmm12, %%xmm6\n\t"
        "pshufb %%xmm12, %%xmm7\n\t"
        "pshufb %%xmm12, %%xmm8\n\t"

        /* Rounds 0..3 */
        X64_SHA256_RNDS4(-16, "%%xmm5", "%%xmm6", "%%xmm7", "%%xmm8",
                         X64_SHA256_M1("%%xmm5", "%%xmm6"), "")
        /* Rounds 4..51 (3 x 16 rounds; xmm5 is dead after round 51 so final M1 is harmless). */
        "1:\n\t"
        X64_SHA256_RNDS4(0,  "%%xmm6", "%%xmm7", "%%xmm8", "%%xmm5",
                         X64_SHA256_M1("%%xmm6", "%%xmm7"),
                         X64_SHA256_M2("%%xmm5", "%%xmm7", "%%xmm8"))
        X64_SHA256_RNDS4(16, "%%xmm7", "%%xmm8", "%%xmm5", "%%xmm6",
                         X64_SHA256_M1("%%xmm7", "%%xmm8"),
                         X64_SHA256_M2("%%xmm6", "%%xmm8", "%%xmm5"))
        X64_SHA256_RNDS4(32, "%%xmm8", "%%xmm5", "%%xmm6", "%%xmm7",
                         X64_SHA256_M1("%%xmm8", "%%xmm5"),
                         X64_SHA256_M2("%%xmm7", "%%xmm5", "%%xmm6"))
        X64_SHA256_RNDS4(48, "%%xmm5", "%%xmm6", "%%xmm7", "%%xmm8",
                         X64_SHA256_M1("%%xmm5", "%%xmm6"),
                         X64_SHA256_M2("%%xmm8", "%%xmm6", "%%xmm7"))
        "addq $64, %[kp]\n\t"
        "decl %[cnt]\n\t"
        "jnz 1b\n\t"
        /* Rounds 52..63 */
        X64_SHA256_RNDS4(0,  "%%xmm6", "%%xmm7", "%%xmm8", "%%xmm5", "", "")
        X64_SHA256_RNDS4(16, "%%xmm7", "%%xmm8", "%%xmm5", "%%xmm6", "", "")
        X64_SHA256_RNDS4(32, "%%xmm8", "%%xmm5", "%%xmm6", "%%xmm7", "", "")

        /* Add saved state and unpack back to state[0..7]. */
        "paddd %%xmm10, %%xmm1\n\t"
        "paddd %%xmm11, %%xmm2\n\t"
        "movdqa %%xmm2, %%xmm3\n\t"
        "punpckhqdq %%xmm1, %%xmm3\n\t"
        "movdqa %%xmm2, %%xmm4\n\t"
        "punpcklqdq %%xmm1, %%xmm4\n\t"
        "pshufd $0x1B, %%xmm3, %%xmm3\n\t"
        "pshufd $0x1B, %%xmm4, %%xmm4\n\t"
        "movdqu %%xmm3, 0(%[st])\n\t"
        "movdqu %%xmm4, 16(%[st])\n\t"
        : [kp] "+&r"(kp), [cnt] "+&r"(cnt)
        : [st] "r"(state), [blk] "r"(block), [shuf] "r"(bswap32_mask)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "cc", "memory"
    );
#undef X64_SHA256_RNDS4
#undef X64_SHA256_M1
#undef X64_SHA256_M2
}
#endif /* uECC_X64_CAN_SHA */

#if !uECC_X64_STATIC_SHA
static uint32_t x64_sha256_sched(uint32_t W[16], unsigned idx) {
    uint32_t w15 = W[(idx + 1u) & 15u];
    uint32_t w2  = W[(idx + 14u) & 15u];
    uint32_t s0  = ((w15 >> 7u) | (w15 << 25u)) ^ ((w15 >> 18u) | (w15 << 14u)) ^ (w15 >> 3u);
    uint32_t s1  = ((w2 >> 17u) | (w2 << 15u)) ^ ((w2 >> 19u) | (w2 << 13u)) ^ (w2 >> 10u);
    uint32_t w   = W[idx & 15u] + s0 + W[(idx + 9u) & 15u] + s1;
    W[idx & 15u] = w;
    return w;
}

/* 8-round-unrolled baseline x86-64 SHA-256 compression (zero state register copies). */
uECC_MAYBE_UNUSED
static void x64_sha256_compress_base(uint32_t state[8],
                                     const uint8_t block[64],
                                     const uint32_t k_tbl[64]) {
    uint32_t W[16];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    unsigned i;

    for (i = 0; i < 16u; ++i) {
        const uint8_t *p = block + i * 4u;
        W[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    }

#define X64_R32(x, n) (((x) >> (n)) | ((x) << (32u - (n))))
#define X64_SHA256_STEP(A, B, C, D, E, F, G, H, WI, KI) do { \
    uint32_t _s1 = X64_R32((E), 6u) ^ X64_R32((E), 11u) ^ X64_R32((E), 25u); \
    uint32_t _ch = ((E) & (F)) ^ ((~(E)) & (G)); \
    uint32_t _t1 = (H) + _s1 + _ch + (KI) + (WI); \
    uint32_t _s0 = X64_R32((A), 2u) ^ X64_R32((A), 13u) ^ X64_R32((A), 22u); \
    uint32_t _mj = ((A) & (B)) ^ ((A) & (C)) ^ ((B) & (C)); \
    (D) += _t1; \
    (H) = _t1 + _s0 + _mj; \
} while (0)

    for (i = 0; i < 16u; i += 8u) {
        X64_SHA256_STEP(a, b, c, d, e, f, g, h, W[i + 0u], k_tbl[i + 0u]);
        X64_SHA256_STEP(h, a, b, c, d, e, f, g, W[i + 1u], k_tbl[i + 1u]);
        X64_SHA256_STEP(g, h, a, b, c, d, e, f, W[i + 2u], k_tbl[i + 2u]);
        X64_SHA256_STEP(f, g, h, a, b, c, d, e, W[i + 3u], k_tbl[i + 3u]);
        X64_SHA256_STEP(e, f, g, h, a, b, c, d, W[i + 4u], k_tbl[i + 4u]);
        X64_SHA256_STEP(d, e, f, g, h, a, b, c, W[i + 5u], k_tbl[i + 5u]);
        X64_SHA256_STEP(c, d, e, f, g, h, a, b, W[i + 6u], k_tbl[i + 6u]);
        X64_SHA256_STEP(b, c, d, e, f, g, h, a, W[i + 7u], k_tbl[i + 7u]);
    }
    for (i = 16u; i < 64u; i += 8u) {
        X64_SHA256_STEP(a, b, c, d, e, f, g, h, x64_sha256_sched(W, i + 0u), k_tbl[i + 0u]);
        X64_SHA256_STEP(h, a, b, c, d, e, f, g, x64_sha256_sched(W, i + 1u), k_tbl[i + 1u]);
        X64_SHA256_STEP(g, h, a, b, c, d, e, f, x64_sha256_sched(W, i + 2u), k_tbl[i + 2u]);
        X64_SHA256_STEP(f, g, h, a, b, c, d, e, x64_sha256_sched(W, i + 3u), k_tbl[i + 3u]);
        X64_SHA256_STEP(e, f, g, h, a, b, c, d, x64_sha256_sched(W, i + 4u), k_tbl[i + 4u]);
        X64_SHA256_STEP(d, e, f, g, h, a, b, c, x64_sha256_sched(W, i + 5u), k_tbl[i + 5u]);
        X64_SHA256_STEP(c, d, e, f, g, h, a, b, x64_sha256_sched(W, i + 6u), k_tbl[i + 6u]);
        X64_SHA256_STEP(b, c, d, e, f, g, h, a, x64_sha256_sched(W, i + 7u), k_tbl[i + 7u]);
    }
#undef X64_R32
#undef X64_SHA256_STEP

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    X64_WIPE(W);
}
#endif /* !uECC_X64_STATIC_SHA */

uECC_MAYBE_UNUSED
static void x64_sha256_compress(uint32_t state[8],
                                const uint8_t block[64],
                                const uint32_t k_tbl[64]) {
#if uECC_X64_STATIC_SHA
    x64_sha256_compress_shani(state, block, k_tbl);
#elif uECC_X64_CAN_SHA
    if (uECC_X64_HAS_SHA()) {
        x64_sha256_compress_shani(state, block, k_tbl);
        return;
    }
    x64_sha256_compress_base(state, block, k_tbl);
#else
    x64_sha256_compress_base(state, block, k_tbl);
#endif
}
#define asm_sha256_compress 1

#endif /* uECC_SUPPORTS_SHA256 */

/* ============================================================================
   SHA-512: AVX2 vectorized message schedule + 8-round-unrolled compression
   ============================================================================ */

#if uECC_NEED_BUILTIN_SHA512 && (uECC_SHA_COMPACT == 0)

#define X64_R64(x, n) (((x) >> (n)) | ((x) << (64u - (n))))
#define X64_SHA512_STEP(A, B, C, D, E, F, G, H, WK) do { \
    uint64_t _s1 = X64_R64((E), 14u) ^ X64_R64((E), 18u) ^ X64_R64((E), 41u); \
    uint64_t _ch = ((E) & (F)) ^ ((~(E)) & (G)); \
    uint64_t _t1 = (H) + _s1 + _ch + (WK); \
    uint64_t _s0 = X64_R64((A), 28u) ^ X64_R64((A), 34u) ^ X64_R64((A), 39u); \
    uint64_t _mj = ((A) & (B)) ^ ((A) & (C)) ^ ((B) & (C)); \
    (D) += _t1; \
    (H) = _t1 + _s0 + _mj; \
} while (0)

#if uECC_X64_CAN_AVX2 && (uECC_OPTIMIZATION_LEVEL >= 5)
typedef uint64_t x64_sha512_v4 __attribute__((vector_size(32), aligned(32)));

/* Advance 4 words of SHA-512 schedule in YMM registers and store W0 + K to wkp. */
uECC_X64_TARGET_AVX2
uECC_INLINE void x64_sha512_sched4_avx2(x64_sha512_v4 *w0_io,
                                        x64_sha512_v4 w1,
                                        x64_sha512_v4 w2,
                                        x64_sha512_v4 w3,
                                        const uint64_t *kp,
                                        uint64_t *wkp) {
    x64_sha512_v4 w0 = *w0_io;
    __asm__ volatile (
        "vperm2i128 $0x21, %[w1], %[w0], %%ymm0\n\t"
        "vpalignr   $8, %[w0], %%ymm0, %%ymm0\n\t"
        "vperm2i128 $0x21, %[w3], %[w2], %%ymm1\n\t"
        "vpalignr   $8, %[w2], %%ymm1, %%ymm1\n\t"
        "vpsrlq     $1, %%ymm0, %%ymm2\n\t"
        "vpsllq     $63, %%ymm0, %%ymm3\n\t"
        "vpxor      %%ymm3, %%ymm2, %%ymm2\n\t"
        "vpsrlq     $8, %%ymm0, %%ymm3\n\t"
        "vpxor      %%ymm3, %%ymm2, %%ymm2\n\t"
        "vpsllq     $56, %%ymm0, %%ymm3\n\t"
        "vpxor      %%ymm3, %%ymm2, %%ymm2\n\t"
        "vpsrlq     $7, %%ymm0, %%ymm3\n\t"
        "vpxor      %%ymm3, %%ymm2, %%ymm2\n\t"
        "vpaddq     %%ymm1, %[w0], %[w0]\n\t"
        "vpaddq     %%ymm2, %[w0], %[w0]\n\t"
        "vextracti128 $1, %[w3], %%xmm0\n\t"
        "vpsrlq     $19, %%xmm0, %%xmm2\n\t"
        "vpsllq     $45, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpsrlq     $61, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpsllq     $3, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpsrlq     $6, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vextracti128 $1, %[w0], %%xmm1\n\t"
        "vpaddq     %%xmm2, %x[w0], %%xmm0\n\t"
        "vpsrlq     $19, %%xmm0, %%xmm2\n\t"
        "vpsllq     $45, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpsrlq     $61, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpsllq     $3, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpsrlq     $6, %%xmm0, %%xmm3\n\t"
        "vpxor      %%xmm3, %%xmm2, %%xmm2\n\t"
        "vpaddq     %%xmm2, %%xmm1, %%xmm1\n\t"
        "vinserti128 $1, %%xmm1, %%ymm0, %[w0]\n\t"
        "vpaddq     0(%[kp]), %[w0], %%ymm0\n\t"
        "vmovdqa    %%ymm0, 0(%[wkp])\n\t"
        : [w0] "+&x"(w0)
        : [w1] "x"(w1), [w2] "x"(w2), [w3] "x"(w3), [kp] "r"(kp), [wkp] "r"(wkp)
        : "ymm0", "ymm1", "ymm2", "ymm3", "memory"
    );
    *w0_io = w0;
}

/* AVX2 register-resident SHA-512 message schedule (keeps all 16 rolling W words in
   YMM registers, zero stack W[] traffic) + 8-round-unrolled compression. */
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_sha512_compress_avx2(uint64_t state[8],
                                     const uint8_t block[128],
                                     const uint64_t k_tbl[80]) {
    static const uint8_t bswap64_mask[32] __attribute__((aligned(32))) = {
         7,  6,  5,  4,  3,  2,  1,  0,  15, 14, 13, 12, 11, 10,  9,  8,
        23, 22, 21, 20, 19, 18, 17, 16,  31, 30, 29, 28, 27, 26, 25, 24
    };
    uint64_t WK[80] __attribute__((aligned(32)));
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    x64_sha512_v4 w0, w1, w2, w3;
    unsigned i;

    __asm__ volatile (
        "vmovdqa    (%[shuf]), %%ymm0\n\t"
        "vmovdqu    0(%[blk]), %[w0]\n\t"
        "vmovdqu    32(%[blk]), %[w1]\n\t"
        "vmovdqu    64(%[blk]), %[w2]\n\t"
        "vmovdqu    96(%[blk]), %[w3]\n\t"
        "vpshufb    %%ymm0, %[w0], %[w0]\n\t"
        "vpshufb    %%ymm0, %[w1], %[w1]\n\t"
        "vpshufb    %%ymm0, %[w2], %[w2]\n\t"
        "vpshufb    %%ymm0, %[w3], %[w3]\n\t"
        "vpaddq     0(%[k]), %[w0], %%ymm0\n\t"
        "vpaddq     32(%[k]), %[w1], %%ymm1\n\t"
        "vpaddq     64(%[k]), %[w2], %%ymm2\n\t"
        "vpaddq     96(%[k]), %[w3], %%ymm3\n\t"
        "vmovdqa    %%ymm0, 0(%[wk])\n\t"
        "vmovdqa    %%ymm1, 32(%[wk])\n\t"
        "vmovdqa    %%ymm2, 64(%[wk])\n\t"
        "vmovdqa    %%ymm3, 96(%[wk])\n\t"
        : [w0] "=&x"(w0), [w1] "=&x"(w1), [w2] "=&x"(w2), [w3] "=&x"(w3)
        : [blk] "r"(block), [k] "r"(k_tbl), [wk] "r"(WK), [shuf] "r"(bswap64_mask)
        : "ymm0", "ymm1", "ymm2", "ymm3", "memory"
    );
    for (i = 16u; i < 80u; i += 16u) {
        x64_sha512_sched4_avx2(&w0, w1, w2, w3, k_tbl + i + 0u,  WK + i + 0u);
        x64_sha512_sched4_avx2(&w1, w2, w3, w0, k_tbl + i + 4u,  WK + i + 4u);
        x64_sha512_sched4_avx2(&w2, w3, w0, w1, k_tbl + i + 8u,  WK + i + 8u);
        x64_sha512_sched4_avx2(&w3, w0, w1, w2, k_tbl + i + 12u, WK + i + 12u);
    }

    for (i = 0; i < 80u; i += 8u) {
        X64_SHA512_STEP(a, b, c, d, e, f, g, h, WK[i + 0u]);
        X64_SHA512_STEP(h, a, b, c, d, e, f, g, WK[i + 1u]);
        X64_SHA512_STEP(g, h, a, b, c, d, e, f, WK[i + 2u]);
        X64_SHA512_STEP(f, g, h, a, b, c, d, e, WK[i + 3u]);
        X64_SHA512_STEP(e, f, g, h, a, b, c, d, WK[i + 4u]);
        X64_SHA512_STEP(d, e, f, g, h, a, b, c, WK[i + 5u]);
        X64_SHA512_STEP(c, d, e, f, g, h, a, b, WK[i + 6u]);
        X64_SHA512_STEP(b, c, d, e, f, g, h, a, WK[i + 7u]);
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    X64_WIPE(WK);
}
#endif /* uECC_X64_CAN_AVX2 && (uECC_OPTIMIZATION_LEVEL >= 5) */

#if !uECC_X64_STATIC_AVX2 || (uECC_OPTIMIZATION_LEVEL < 5)
static uint64_t x64_sha512_sched(uint64_t W[16], unsigned idx) {
    uint64_t w15 = W[(idx + 1u) & 15u];
    uint64_t w2  = W[(idx + 14u) & 15u];
    uint64_t s0  = X64_R64(w15, 1u) ^ X64_R64(w15, 8u) ^ (w15 >> 7u);
    uint64_t s1  = X64_R64(w2, 19u) ^ X64_R64(w2, 61u) ^ (w2 >> 6u);
    uint64_t w   = W[idx & 15u] + s0 + W[(idx + 9u) & 15u] + s1;
    W[idx & 15u] = w;
    return w;
}

/* 8-round-unrolled baseline x86-64 SHA-512 compression (zero state register copies). */
uECC_MAYBE_UNUSED
static void x64_sha512_compress_base(uint64_t state[8],
                                     const uint8_t block[128],
                                     const uint64_t k_tbl[80]) {
    uint64_t W[16];
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    unsigned i;

    for (i = 0; i < 16u; ++i) {
        const uint8_t *p = block + i * 8u;
        W[i] = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
               ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
               ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
               ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
    }

    for (i = 0; i < 16u; i += 8u) {
        X64_SHA512_STEP(a, b, c, d, e, f, g, h, W[i + 0u] + k_tbl[i + 0u]);
        X64_SHA512_STEP(h, a, b, c, d, e, f, g, W[i + 1u] + k_tbl[i + 1u]);
        X64_SHA512_STEP(g, h, a, b, c, d, e, f, W[i + 2u] + k_tbl[i + 2u]);
        X64_SHA512_STEP(f, g, h, a, b, c, d, e, W[i + 3u] + k_tbl[i + 3u]);
        X64_SHA512_STEP(e, f, g, h, a, b, c, d, W[i + 4u] + k_tbl[i + 4u]);
        X64_SHA512_STEP(d, e, f, g, h, a, b, c, W[i + 5u] + k_tbl[i + 5u]);
        X64_SHA512_STEP(c, d, e, f, g, h, a, b, W[i + 6u] + k_tbl[i + 6u]);
        X64_SHA512_STEP(b, c, d, e, f, g, h, a, W[i + 7u] + k_tbl[i + 7u]);
    }
    for (i = 16u; i < 80u; i += 8u) {
        X64_SHA512_STEP(a, b, c, d, e, f, g, h, x64_sha512_sched(W, i + 0u) + k_tbl[i + 0u]);
        X64_SHA512_STEP(h, a, b, c, d, e, f, g, x64_sha512_sched(W, i + 1u) + k_tbl[i + 1u]);
        X64_SHA512_STEP(g, h, a, b, c, d, e, f, x64_sha512_sched(W, i + 2u) + k_tbl[i + 2u]);
        X64_SHA512_STEP(f, g, h, a, b, c, d, e, x64_sha512_sched(W, i + 3u) + k_tbl[i + 3u]);
        X64_SHA512_STEP(e, f, g, h, a, b, c, d, x64_sha512_sched(W, i + 4u) + k_tbl[i + 4u]);
        X64_SHA512_STEP(d, e, f, g, h, a, b, c, x64_sha512_sched(W, i + 5u) + k_tbl[i + 5u]);
        X64_SHA512_STEP(c, d, e, f, g, h, a, b, x64_sha512_sched(W, i + 6u) + k_tbl[i + 6u]);
        X64_SHA512_STEP(b, c, d, e, f, g, h, a, x64_sha512_sched(W, i + 7u) + k_tbl[i + 7u]);
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    X64_WIPE(W);
}
#endif /* !uECC_X64_STATIC_AVX2 || (uECC_OPTIMIZATION_LEVEL < 5) */

#undef X64_R64
#undef X64_SHA512_STEP

uECC_MAYBE_UNUSED
static void x64_sha512_compress(uint64_t state[8],
                                const uint8_t block[128],
                                const uint64_t k_tbl[80]) {
#if uECC_X64_CAN_AVX2 && (uECC_OPTIMIZATION_LEVEL >= 5)
#if uECC_X64_STATIC_AVX2
    x64_sha512_compress_avx2(state, block, k_tbl);
#else
    if (uECC_X64_HAS_AVX2()) {
        x64_sha512_compress_avx2(state, block, k_tbl);
        return;
    }
    x64_sha512_compress_base(state, block, k_tbl);
#endif
#else
    x64_sha512_compress_base(state, block, k_tbl);
#endif
}
#define asm_sha512_compress 1

#endif /* uECC_NEED_BUILTIN_SHA512 && (uECC_SHA_COMPACT == 0) */

#endif /* x86-64 GNU asm L2+ */
#endif /* _UECC_ASM_X64_SHA_H_ */
