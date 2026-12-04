/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Desktop-tier x86-64 constant-time table scanners (AVX-512 zmm / AVX2 ymm / SSE2 xmm)
   and 0-doubling w=7 regular odd signed-digit fixed-base Weierstrass scalar
   multiplication (x64_ecc_mult_G_desktop).

   - Zero point doublings (36 madds for 256-bit curves, 54 madds for 384-bit curves).
   - 100% constant-time and cache-safe: every entry in each window is unconditionally
     loaded in linear order and selected in SIMD registers (no masked memory loads, no
     secret-dependent branches or addresses).
   - Zero external headers (<immintrin.h> not required); freestanding C99 & C++ clean. */

#ifndef _UECC_ASM_X64_DESKTOP_H_
#define _UECC_ASM_X64_DESKTOP_H_

#if uECC_X64_DESKTOP_TABLES && (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM

/* ============================================================================
   Constant-time linear table scanners (unconditional loads, register-only blend)
   ============================================================================ */

#if uECC_HAS_WEIERSTRASS && uECC_FIXED_BASE_COMB && (uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS)

/* ---- 64-byte affine points (4-word curves: secp224r1, secp256r1, secp256k1, bp256) ---- */

#if uECC_X64_CAN_IFMA
/* AVX-512 512-bit zmm scanner: 1 aligned 64-byte load per point, register-only merge blend. */
uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_dtbl_sel_64b_zmm(uint64_t *ox,
                                 uint64_t *oy,
                                 const uint64_t *tbl,
                                 uint32_t count,
                                 uint32_t idx) {
    uint64_t out[8] __attribute__((aligned(64)));
    uint64_t target = (uint64_t)idx;
    uint64_t one = 1ull;
    const uint64_t *p = tbl;
    uint32_t n = count;
    __asm__ volatile (
        "vpxorq       %%zmm0, %%zmm0, %%zmm0\n\t"
        "vpbroadcastq %[tgt], %%zmm2\n\t"
        "vpxorq       %%zmm3, %%zmm3, %%zmm3\n\t"
        "vpbroadcastq %[one], %%zmm4\n\t"
        "1:\n\t"
        "vmovdqa64    0(%[p]), %%zmm1\n\t"
        "vpcmpeqq     %%zmm2, %%zmm3, %%k1\n\t"
        "vpaddq       %%zmm4, %%zmm3, %%zmm3\n\t"
        "vmovdqa64    %%zmm1, %%zmm0%{%%k1%}\n\t"
        "addq         $64, %[p]\n\t"
        "decl         %[n]\n\t"
        "jnz          1b\n\t"
        "vmovdqa64    %%zmm0, 0(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [tgt] "r"(target), [one] "r"(one), [out] "r"(out)
        : "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "k1", "cc", "memory"
    );
    ox[0] = out[0]; ox[1] = out[1]; ox[2] = out[2]; ox[3] = out[3];
    oy[0] = out[4]; oy[1] = out[5]; oy[2] = out[6]; oy[3] = out[7];
}
#endif /* uECC_X64_CAN_IFMA */

#if uECC_X64_CAN_AVX2
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_dtbl_sel_64b_avx2(uint64_t *ox,
                                  uint64_t *oy,
                                  const uint64_t *tbl,
                                  uint32_t count,
                                  uint32_t idx) {
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    __asm__ volatile (
        "vpxor       %%ymm0, %%ymm0, %%ymm0\n\t"
        "vpxor       %%ymm1, %%ymm1, %%ymm1\n\t"
        "vmovd       %[idx], %%xmm2\n\t"
        "vpbroadcastd %%xmm2, %%ymm2\n\t"
        "vpxor       %%ymm3, %%ymm3, %%ymm3\n\t"
        "vmovd       %[one], %%xmm4\n\t"
        "vpbroadcastd %%xmm4, %%ymm4\n\t"
        "1:\n\t"
        "vmovdqa     0(%[p]), %%ymm6\n\t"
        "vmovdqa     32(%[p]), %%ymm7\n\t"
        "vpcmpeqd    %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpaddd      %%ymm4, %%ymm3, %%ymm3\n\t"
        "vpand       %%ymm5, %%ymm6, %%ymm6\n\t"
        "vpand       %%ymm5, %%ymm7, %%ymm7\n\t"
        "vpor        %%ymm6, %%ymm0, %%ymm0\n\t"
        "vpor        %%ymm7, %%ymm1, %%ymm1\n\t"
        "addq        $64, %[p]\n\t"
        "decl        %[n]\n\t"
        "jnz         1b\n\t"
        "vmovdqu     %%ymm0, 0(%[ox])\n\t"
        "vmovdqu     %%ymm1, 0(%[oy])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [idx] "r"(idx), [one] "r"(one), [ox] "r"(ox), [oy] "r"(oy)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7", "cc", "memory"
    );
}
#endif /* uECC_X64_CAN_AVX2 */

#if !uECC_X64_STATIC_AVX2
uECC_MAYBE_UNUSED
static void x64_dtbl_sel_64b_sse2(uint64_t *ox,
                                  uint64_t *oy,
                                  const uint64_t *tbl,
                                  uint32_t count,
                                  uint32_t idx) {
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    __asm__ volatile (
        "pxor    %%xmm0, %%xmm0\n\t"
        "pxor    %%xmm1, %%xmm1\n\t"
        "pxor    %%xmm2, %%xmm2\n\t"
        "pxor    %%xmm3, %%xmm3\n\t"
        "movd    %[idx], %%xmm4\n\t"
        "pshufd  $0x00, %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[one], %%xmm6\n\t"
        "pshufd  $0x00, %%xmm6, %%xmm6\n\t"
        "1:\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "movdqa  0(%[p]), %%xmm8\n\t"
        "movdqa  16(%[p]), %%xmm9\n\t"
        "movdqa  32(%[p]), %%xmm10\n\t"
        "movdqa  48(%[p]), %%xmm11\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "pand    %%xmm7, %%xmm9\n\t"
        "pand    %%xmm7, %%xmm10\n\t"
        "pand    %%xmm7, %%xmm11\n\t"
        "por     %%xmm8, %%xmm0\n\t"
        "por     %%xmm9, %%xmm1\n\t"
        "por     %%xmm10, %%xmm2\n\t"
        "por     %%xmm11, %%xmm3\n\t"
        "addq    $64, %[p]\n\t"
        "decl    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[ox])\n\t"
        "movdqu  %%xmm1, 16(%[ox])\n\t"
        "movdqu  %%xmm2, 0(%[oy])\n\t"
        "movdqu  %%xmm3, 16(%[oy])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [idx] "r"(idx), [one] "r"(one), [ox] "r"(ox), [oy] "r"(oy)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "cc", "memory"
    );
}
#endif /* !uECC_X64_STATIC_AVX2 */

/* ---- 96-byte affine points (6-word curves: secp384r1, brainpoolP384r1) ---- */

#if uECC_X64_CAN_IFMA
/* AVX-512 512-bit zmm scanner for 96-byte entries: 3 aligned 64-byte loads per 2 entries
   (even count, which holds for all 384-bit windows: 64, 32, 18), plus odd-tail fallback. */
uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_dtbl_sel_96b_zmm(uint64_t *ox,
                                 uint64_t *oy,
                                 const uint64_t *tbl,
                                 uint32_t count,
                                 uint32_t idx) {
    uint64_t out[12] __attribute__((aligned(32)));
    uint64_t target = (uint64_t)idx;
    uint64_t one = 1ull;
    const uint64_t *p = tbl;
    uint32_t pairs = count >> 1;
    __asm__ volatile (
        "vpxor        %%ymm0, %%ymm0, %%ymm0\n\t"
        "vpxor        %%ymm1, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm2, %%ymm2, %%ymm2\n\t"
        "vpbroadcastq %[tgt], %%ymm3\n\t"
        "vpxor        %%ymm4, %%ymm4, %%ymm4\n\t"
        "vpbroadcastq %[one], %%ymm5\n\t"
        "testl        %[pairs], %[pairs]\n\t"
        "jz           2f\n\t"
        "1:\n\t"
        /* Load 2 entries (192 bytes) via 3 aligned 64-byte loads */
        "vmovdqa64    0(%[p]), %%zmm6\n\t"
        "vmovdqa64    64(%[p]), %%zmm7\n\t"
        "vmovdqa64    128(%[p]), %%zmm8\n\t"
        /* Entry 0: ymm6, hi(zmm6), ymm7 */
        "vextracti64x4 $1, %%zmm6, %%ymm9\n\t"
        "vpcmpeqq     %%ymm3, %%ymm4, %%k1\n\t"
        "vpaddq       %%ymm5, %%ymm4, %%ymm4\n\t"
        "vmovdqa64    %%ymm6, %%ymm0%{%%k1%}\n\t"
        "vmovdqa64    %%ymm9, %%ymm1%{%%k1%}\n\t"
        "vmovdqa64    %%ymm7, %%ymm2%{%%k1%}\n\t"
        /* Entry 1: hi(zmm7), ymm8, hi(zmm8) */
        "vextracti64x4 $1, %%zmm7, %%ymm9\n\t"
        "vextracti64x4 $1, %%zmm8, %%ymm10\n\t"
        "vpcmpeqq     %%ymm3, %%ymm4, %%k1\n\t"
        "vpaddq       %%ymm5, %%ymm4, %%ymm4\n\t"
        "vmovdqa64    %%ymm9, %%ymm0%{%%k1%}\n\t"
        "vmovdqa64    %%ymm8, %%ymm1%{%%k1%}\n\t"
        "vmovdqa64    %%ymm10, %%ymm2%{%%k1%}\n\t"
        "addq         $192, %[p]\n\t"
        "decl         %[pairs]\n\t"
        "jnz          1b\n\t"
        "2:\n\t"
        "testl        $1, %[cnt]\n\t"
        "jz           3f\n\t"
        "vmovdqa      0(%[p]), %%ymm6\n\t"
        "vmovdqa      32(%[p]), %%ymm7\n\t"
        "vmovdqa      64(%[p]), %%ymm8\n\t"
        "vpcmpeqq     %%ymm3, %%ymm4, %%k1\n\t"
        "vmovdqa64    %%ymm6, %%ymm0%{%%k1%}\n\t"
        "vmovdqa64    %%ymm7, %%ymm1%{%%k1%}\n\t"
        "vmovdqa64    %%ymm8, %%ymm2%{%%k1%}\n\t"
        "3:\n\t"
        "vmovdqa      %%ymm0, 0(%[out])\n\t"
        "vmovdqa      %%ymm1, 32(%[out])\n\t"
        "vmovdqa      %%ymm2, 64(%[out])\n\t"
        : [p] "+&r"(p), [pairs] "+&r"(pairs)
        : [tgt] "r"(target), [one] "r"(one), [cnt] "r"(count), [out] "r"(out)
        : "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5",
          "zmm6", "zmm7", "zmm8", "zmm9", "zmm10", "k1", "cc", "memory"
    );
    ox[0] = out[0]; ox[1] = out[1]; ox[2] = out[2];
    ox[3] = out[3]; ox[4] = out[4]; ox[5] = out[5];
    oy[0] = out[6]; oy[1] = out[7]; oy[2] = out[8];
    oy[3] = out[9]; oy[4] = out[10]; oy[5] = out[11];
}
#endif /* uECC_X64_CAN_IFMA */

#if uECC_X64_CAN_AVX2
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_dtbl_sel_96b_avx2(uint64_t *ox,
                                  uint64_t *oy,
                                  const uint64_t *tbl,
                                  uint32_t count,
                                  uint32_t idx) {
    uint64_t out[12] __attribute__((aligned(32)));
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    __asm__ volatile (
        "vpxor        %%ymm0, %%ymm0, %%ymm0\n\t"
        "vpxor        %%ymm1, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm2, %%ymm2, %%ymm2\n\t"
        "vmovd        %[idx], %%xmm3\n\t"
        "vpbroadcastd %%xmm3, %%ymm3\n\t"
        "vpxor        %%ymm4, %%ymm4, %%ymm4\n\t"
        "vmovd        %[one], %%xmm5\n\t"
        "vpbroadcastd %%xmm5, %%ymm5\n\t"
        "1:\n\t"
        "vmovdqa      0(%[p]), %%ymm7\n\t"
        "vmovdqa      32(%[p]), %%ymm8\n\t"
        "vmovdqa      64(%[p]), %%ymm9\n\t"
        "vpcmpeqd     %%ymm3, %%ymm4, %%ymm6\n\t"
        "vpaddd       %%ymm5, %%ymm4, %%ymm4\n\t"
        "vpand        %%ymm6, %%ymm7, %%ymm7\n\t"
        "vpand        %%ymm6, %%ymm8, %%ymm8\n\t"
        "vpand        %%ymm6, %%ymm9, %%ymm9\n\t"
        "vpor         %%ymm7, %%ymm0, %%ymm0\n\t"
        "vpor         %%ymm8, %%ymm1, %%ymm1\n\t"
        "vpor         %%ymm9, %%ymm2, %%ymm2\n\t"
        "addq         $96, %[p]\n\t"
        "decl         %[n]\n\t"
        "jnz          1b\n\t"
        "vmovdqa      %%ymm0, 0(%[out])\n\t"
        "vmovdqa      %%ymm1, 32(%[out])\n\t"
        "vmovdqa      %%ymm2, 64(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [idx] "r"(idx), [one] "r"(one), [out] "r"(out)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6",
          "ymm7", "ymm8", "ymm9", "cc", "memory"
    );
    ox[0] = out[0]; ox[1] = out[1]; ox[2] = out[2];
    ox[3] = out[3]; ox[4] = out[4]; ox[5] = out[5];
    oy[0] = out[6]; oy[1] = out[7]; oy[2] = out[8];
    oy[3] = out[9]; oy[4] = out[10]; oy[5] = out[11];
}
#endif /* uECC_X64_CAN_AVX2 */

#if !uECC_X64_STATIC_AVX2
uECC_MAYBE_UNUSED
static void x64_dtbl_sel_96b_sse2(uint64_t *ox,
                                  uint64_t *oy,
                                  const uint64_t *tbl,
                                  uint32_t count,
                                  uint32_t idx) {
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    __asm__ volatile (
        "pxor    %%xmm0, %%xmm0\n\t"
        "pxor    %%xmm1, %%xmm1\n\t"
        "pxor    %%xmm2, %%xmm2\n\t"
        "pxor    %%xmm3, %%xmm3\n\t"
        "pxor    %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[idx], %%xmm6\n\t"
        "pshufd  $0x00, %%xmm6, %%xmm6\n\t"
        "pxor    %%xmm7, %%xmm7\n\t"
        "movd    %[one], %%xmm8\n\t"
        "pshufd  $0x00, %%xmm8, %%xmm8\n\t"
        "1:\n\t"
        "movdqa  %%xmm7, %%xmm9\n\t"
        "pcmpeqd %%xmm6, %%xmm9\n\t"
        "paddd   %%xmm8, %%xmm7\n\t"
        "movdqa  0(%[p]), %%xmm10\n\t"
        "movdqa  16(%[p]), %%xmm11\n\t"
        "movdqa  32(%[p]), %%xmm12\n\t"
        "movdqa  48(%[p]), %%xmm13\n\t"
        "movdqa  64(%[p]), %%xmm14\n\t"
        "movdqa  80(%[p]), %%xmm15\n\t"
        "pand    %%xmm9, %%xmm10\n\t"
        "pand    %%xmm9, %%xmm11\n\t"
        "pand    %%xmm9, %%xmm12\n\t"
        "pand    %%xmm9, %%xmm13\n\t"
        "pand    %%xmm9, %%xmm14\n\t"
        "pand    %%xmm9, %%xmm15\n\t"
        "por     %%xmm10, %%xmm0\n\t"
        "por     %%xmm11, %%xmm1\n\t"
        "por     %%xmm12, %%xmm2\n\t"
        "por     %%xmm13, %%xmm3\n\t"
        "por     %%xmm14, %%xmm4\n\t"
        "por     %%xmm15, %%xmm5\n\t"
        "addq    $96, %[p]\n\t"
        "decl    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[ox])\n\t"
        "movdqu  %%xmm1, 16(%[ox])\n\t"
        "movdqu  %%xmm2, 32(%[ox])\n\t"
        "movdqu  %%xmm3, 0(%[oy])\n\t"
        "movdqu  %%xmm4, 16(%[oy])\n\t"
        "movdqu  %%xmm5, 32(%[oy])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [idx] "r"(idx), [one] "r"(one), [ox] "r"(ox), [oy] "r"(oy)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "cc", "memory"
    );
}
#endif /* !uECC_X64_STATIC_AVX2 */

/* ---- 48-byte affine points (3-word curves: secp160r1, secp192r1) ---- */

#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1
uECC_MAYBE_UNUSED
static void x64_dtbl_sel_48b_sse2(uint64_t *ox,
                                  uint64_t *oy,
                                  const uint64_t *tbl,
                                  uint32_t count,
                                  uint32_t idx) {
    uint64_t out[6] __attribute__((aligned(16)));
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    __asm__ volatile (
        "pxor    %%xmm0, %%xmm0\n\t"
        "pxor    %%xmm1, %%xmm1\n\t"
        "pxor    %%xmm2, %%xmm2\n\t"
        "movd    %[idx], %%xmm3\n\t"
        "pshufd  $0x00, %%xmm3, %%xmm3\n\t"
        "pxor    %%xmm4, %%xmm4\n\t"
        "movd    %[one], %%xmm5\n\t"
        "pshufd  $0x00, %%xmm5, %%xmm5\n\t"
        "1:\n\t"
        "movdqa  %%xmm4, %%xmm6\n\t"
        "pcmpeqd %%xmm3, %%xmm6\n\t"
        "paddd   %%xmm5, %%xmm4\n\t"
        "movdqa  0(%[p]), %%xmm7\n\t"
        "movdqa  16(%[p]), %%xmm8\n\t"
        "movdqa  32(%[p]), %%xmm9\n\t"
        "pand    %%xmm6, %%xmm7\n\t"
        "pand    %%xmm6, %%xmm8\n\t"
        "pand    %%xmm6, %%xmm9\n\t"
        "por     %%xmm7, %%xmm0\n\t"
        "por     %%xmm8, %%xmm1\n\t"
        "por     %%xmm9, %%xmm2\n\t"
        "addq    $48, %[p]\n\t"
        "decl    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqa  %%xmm0, 0(%[out])\n\t"
        "movdqa  %%xmm1, 16(%[out])\n\t"
        "movdqa  %%xmm2, 32(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [idx] "r"(idx), [one] "r"(one), [out] "r"(out)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6",
          "xmm7", "xmm8", "xmm9", "cc", "memory"
    );
    ox[0] = out[0]; ox[1] = out[1]; ox[2] = out[2];
    oy[0] = out[3]; oy[1] = out[4]; oy[2] = out[5];
}
#endif

static void x64_dtbl_select_point(uECC_word_t *ox,
                                  uECC_word_t *oy,
                                  const uint64_t *tbl,
                                  uint32_t count,
                                  uint8_t idx,
                                  uint8_t neg,
                                  uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uECC_word_t bn = (uECC_word_t)neg;
    uECC_word_t nmask;
    unsigned j;

    if (nw == 4) {
#if uECC_X64_CAN_IFMA
        if (uECC_X64_HAS_IFMA()) {
            x64_dtbl_sel_64b_zmm(ox, oy, tbl, count, (uint32_t)idx);
        } else
#endif
#if uECC_X64_STATIC_AVX2
        {
            x64_dtbl_sel_64b_avx2(ox, oy, tbl, count, (uint32_t)idx);
        }
#elif uECC_X64_CAN_AVX2
        if (uECC_X64_HAS_AVX2()) {
            x64_dtbl_sel_64b_avx2(ox, oy, tbl, count, (uint32_t)idx);
        } else {
            x64_dtbl_sel_64b_sse2(ox, oy, tbl, count, (uint32_t)idx);
        }
#else
        {
            x64_dtbl_sel_64b_sse2(ox, oy, tbl, count, (uint32_t)idx);
        }
#endif
    }
#if uECC_SUPPORTS_384
    else if (nw == 6) {
#if uECC_X64_CAN_IFMA
        if (uECC_X64_HAS_IFMA()) {
            x64_dtbl_sel_96b_zmm(ox, oy, tbl, count, (uint32_t)idx);
        } else
#endif
#if uECC_X64_STATIC_AVX2
        {
            x64_dtbl_sel_96b_avx2(ox, oy, tbl, count, (uint32_t)idx);
        }
#elif uECC_X64_CAN_AVX2
        if (uECC_X64_HAS_AVX2()) {
            x64_dtbl_sel_96b_avx2(ox, oy, tbl, count, (uint32_t)idx);
        } else {
            x64_dtbl_sel_96b_sse2(ox, oy, tbl, count, (uint32_t)idx);
        }
#else
        {
            x64_dtbl_sel_96b_sse2(ox, oy, tbl, count, (uint32_t)idx);
        }
#endif
    }
#endif
#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1
    else {
        x64_dtbl_sel_48b_sse2(ox, oy, tbl, count, (uint32_t)idx);
    }
#endif

    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_R(bn);
    nmask = (uECC_word_t)0 - bn;
    for (j = 0; j < (unsigned)nw; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}

static const uint64_t *x64_dtbl_lookup(uECC_Curve curve,
                                       uint32_t *num_win_out,
                                       uint32_t *top_cnt_out) {
#if uECC_SUPPORTS_secp256r1 && uECC_USE_P256_MONT
    if (curve == &curve_secp256r1) {
        *num_win_out = uECC_X64_DTBL_W_secp256r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_secp256r1;
        return x64_dtbl_secp256r1;
    }
#endif
#if uECC_SUPPORTS_secp256k1
    if (curve == &curve_secp256k1) {
        *num_win_out = uECC_X64_DTBL_W_secp256k1;
        *top_cnt_out = uECC_X64_DTBL_TOP_secp256k1;
        return x64_dtbl_secp256k1;
    }
#endif
#if uECC_SUPPORTS_secp384r1
    if (curve == &curve_secp384r1) {
        *num_win_out = uECC_X64_DTBL_W_secp384r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_secp384r1;
        return x64_dtbl_secp384r1;
    }
#endif
#if uECC_SUPPORTS_brainpoolP256r1 && uECC_USE_BRAINPOOL_MONT
    if (curve == &curve_brainpoolP256r1) {
        *num_win_out = uECC_X64_DTBL_W_brainpoolP256r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_brainpoolP256r1;
        return x64_dtbl_brainpoolP256r1;
    }
#endif
#if uECC_SUPPORTS_brainpoolP384r1 && uECC_USE_BRAINPOOL_MONT
    if (curve == &curve_brainpoolP384r1) {
        *num_win_out = uECC_X64_DTBL_W_brainpoolP384r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_brainpoolP384r1;
        return x64_dtbl_brainpoolP384r1;
    }
#endif
#if uECC_SUPPORTS_secp224r1
    if (curve == &curve_secp224r1) {
        *num_win_out = uECC_X64_DTBL_W_secp224r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_secp224r1;
        return x64_dtbl_secp224r1;
    }
#endif
#if uECC_SUPPORTS_secp192r1
    if (curve == &curve_secp192r1) {
        *num_win_out = uECC_X64_DTBL_W_secp192r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_secp192r1;
        return x64_dtbl_secp192r1;
    }
#endif
#if uECC_SUPPORTS_secp160r1
    if (curve == &curve_secp160r1) {
        *num_win_out = uECC_X64_DTBL_W_secp160r1;
        *top_cnt_out = uECC_X64_DTBL_TOP_secp160r1;
        return x64_dtbl_secp160r1;
    }
#endif
    (void)curve;
    *num_win_out = 0u;
    *top_cnt_out = 0u;
    return 0;
}

/* Constant-time 0-doubling w=7 fixed-base scalar multiplication result = scalar * G.
   Returns 1 if handled via desktop table, or 0 if caller should fall back (e.g. P-256
   with uECC_P256_MONTGOMERY=0). */
uECC_MAYBE_UNUSED
static int x64_ecc_mult_G_desktop(uECC_word_t *result,
                                  const uECC_word_t *scalar,
                                  const uECC_word_t *initial_Z,
                                  uECC_Curve curve) {
    uint32_t num_win = 0u, top_cnt = 0u;
    const uint64_t *dtbl = x64_dtbl_lookup(curve, &num_win, &top_cnt);
    uECC_word_t k_red[uECC_MAX_WORDS], k_odd[uECC_MAX_WORDS];
    uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS], rz[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS], ty[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    unsigned nw_u = (unsigned)nw;
    unsigned nnw_u = (unsigned)nnw;
    uECC_word_t borrow, bmask, even, emask, zero_y;
    uint32_t j;
    unsigned w;

    if (!dtbl) {
        return 0;
    }

    /* Reduce scalar mod n in constant time (handles 1 <= scalar < 2n). */
    k_odd[0] = 0;
    borrow = uECC_vli_sub(k_odd, scalar, curve->n, nnw);
    bmask = (uECC_word_t)0 - borrow;
    uECC_BARRIER_G(bmask);
    for (w = 0; w < nnw_u; ++w) {
        k_red[w] = (k_odd[w] & (uECC_word_t)~bmask) | (scalar[w] & bmask);
    }

    /* Convert scalar to odd k_odd in [1, n-1]: if even, use n - k_red and negate final Y. */
    even = (uECC_word_t)((k_red[0] & 1u) ^ 1u);
    emask = (uECC_word_t)0 - even;
    uECC_vli_sub(k_odd, curve->n, k_red, nnw);
    uECC_BARRIER_G(emask);
    for (w = 0; w < nnw_u; ++w) {
        k_odd[w] = (k_red[w] & (uECC_word_t)~emask) | (k_odd[w] & emask);
    }

    /* Accumulate W windows ascending j = 0 .. W - 1 (ZERO doublings!). */
    for (j = 0u; j < num_win; ++j) {
        unsigned b0 = j * 7u + 1u;
        unsigned wi = b0 >> 6;
        unsigned sh = b0 & 63u;
        uint64_t wv = (wi < nnw_u) ? (k_odd[wi] >> sh) : 0ull;
        uint8_t raw, c_next, neg, idx;
        uint32_t cnt = (j == num_win - 1u) ? top_cnt : 64u;
        const uint64_t *win_ptr = dtbl + (size_t)j * 64u * 2u * (size_t)nw_u;

        if (sh > 58u && (wi + 1u) < nnw_u) {
            wv |= k_odd[wi + 1u] << (64u - sh);
        }
        raw = (uint8_t)(wv & 63u);
        if (j == num_win - 1u) {
            c_next = 1u;
        } else {
            unsigned bc = (j + 1u) * 7u;
            c_next = (uint8_t)((k_odd[bc >> 6] >> (bc & 63u)) & 1u);
        }
        neg = (uint8_t)(c_next ^ 1u);
        uECC_BARRIER_R(neg);
        idx = (uint8_t)(raw ^ ((uint8_t)(0u - neg) & 63u));

        if (j == 0u) {
            x64_dtbl_select_point(rx, ry, win_ptr, cnt, idx, neg, curve);
            if (initial_Z) {
                uECC_vli_set(rz, initial_Z, nw);
                apply_z(rx, ry, rz, curve);
            } else {
                vli_field_set_one(rz, curve);
            }
        } else {
            uECC_word_t dbl_mask;
            x64_dtbl_select_point(tx, ty, win_ptr, cnt, idx, neg, curve);
            dbl_mask = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
            if (j == num_win - 1u) {
                ct_select_doubled_affine(rx, ry, rz, tx, ty, dbl_mask, 0, curve);
            }
        }
    }

    /* Convert from Jacobian to affine, apply conditional negation for even scalar, exit Mont. */
    vli_field_inv(rz, curve);
    apply_z(rx, ry, rz, curve);
    zero_y = ct_vli_is_zero_mask(ry, nw);
    uECC_vli_sub(k_odd, curve->p, ry, nw);
    emask &= (uECC_word_t)~zero_y;
    uECC_BARRIER_G(emask);
    for (w = 0; w < nw_u; ++w) {
        ry[w] ^= (ry[w] ^ k_odd[w]) & emask;
    }
    uECC_vli_set(result, rx, nw);
    uECC_vli_set(result + nw, ry, nw);
    vli_field_point_from_mont(result, curve);
    X64_WIPE(k_red);
    X64_WIPE(k_odd);
    return 1;
}

#define asm_ecc_mult_G_desktop 1

#endif /* uECC_HAS_WEIERSTRASS */

#endif /* uECC_X64_DESKTOP_TABLES && x86-64 GNU asm */
#endif /* _UECC_ASM_X64_DESKTOP_H_ */
