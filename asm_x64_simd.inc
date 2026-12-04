/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* SSE2 (baseline x86-64) and AVX2 (runtime/compile-time dispatched) constant-time,
   cache-safe linear table-selection and conditional-swap kernels for x86-64.
   Every table entry is read sequentially on every call (zero secret-dependent
   branches or memory addresses; preserves uECC_CONSTANT_TIME=1 & uECC_CACHE_SAFE=1). */

#ifndef _UECC_ASM_X64_SIMD_H_
#define _UECC_ASM_X64_SIMD_H_

/* ============================================================================
   Generic constant-time fixed-stride point table scanners (48 B / 64 B / 96 B)
   Reusable by Weierstrass comb, desktop tables, and Curve25519/Ed25519 Niels comb.
   ============================================================================ */

#if uECC_X64_CAN_AVX2
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_ct_select_64b_avx2(uint64_t *out,
                                   const uint64_t *tbl,
                                   uint64_t idx,
                                   uint64_t count) {
    uint64_t one = 1u;
    const uint64_t *p = tbl;
    uint64_t n = count;
    __asm__ volatile (
        "vpxor       %%ymm0, %%ymm0, %%ymm0\n\t"
        "vpxor       %%ymm1, %%ymm1, %%ymm1\n\t"
        "vmovq       %[idx], %%xmm2\n\t"
        "vpbroadcastq %%xmm2, %%ymm2\n\t"
        "vpxor       %%ymm3, %%ymm3, %%ymm3\n\t"
        "vmovq       %[one], %%xmm4\n\t"
        "vpbroadcastq %%xmm4, %%ymm4\n\t"
        "1:\n\t"
        "vpcmpeqq    %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand       0(%[p]), %%ymm5, %%ymm6\n\t"
        "vpor        %%ymm6, %%ymm0, %%ymm0\n\t"
        "vpand       32(%[p]), %%ymm5, %%ymm6\n\t"
        "vpor        %%ymm6, %%ymm1, %%ymm1\n\t"
        "vpaddq      %%ymm4, %%ymm3, %%ymm3\n\t"
        "addq        $64, %[p]\n\t"
        "decq        %[n]\n\t"
        "jnz         1b\n\t"
        "vmovdqu     %%ymm0, 0(%[out])\n\t"
        "vmovdqu     %%ymm1, 32(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [out] "r"(out), [idx] "r"(idx), [one] "r"(one)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "cc", "memory"
    );
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_ct_select_96b_avx2(uint64_t *out,
                                   const uint64_t *tbl,
                                   uint64_t idx,
                                   uint64_t count) {
    uint64_t one = 1u;
    const uint64_t *p = tbl;
    uint64_t n = count;
    __asm__ volatile (
        "vpxor       %%ymm0, %%ymm0, %%ymm0\n\t"
        "vpxor       %%ymm1, %%ymm1, %%ymm1\n\t"
        "vpxor       %%ymm7, %%ymm7, %%ymm7\n\t"
        "vmovq       %[idx], %%xmm2\n\t"
        "vpbroadcastq %%xmm2, %%ymm2\n\t"
        "vpxor       %%ymm3, %%ymm3, %%ymm3\n\t"
        "vmovq       %[one], %%xmm4\n\t"
        "vpbroadcastq %%xmm4, %%ymm4\n\t"
        "1:\n\t"
        "vpcmpeqq    %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand       0(%[p]), %%ymm5, %%ymm6\n\t"
        "vpor        %%ymm6, %%ymm0, %%ymm0\n\t"
        "vpand       32(%[p]), %%ymm5, %%ymm6\n\t"
        "vpor        %%ymm6, %%ymm1, %%ymm1\n\t"
        "vpand       64(%[p]), %%ymm5, %%ymm6\n\t"
        "vpor        %%ymm6, %%ymm7, %%ymm7\n\t"
        "vpaddq      %%ymm4, %%ymm3, %%ymm3\n\t"
        "addq        $96, %[p]\n\t"
        "decq        %[n]\n\t"
        "jnz         1b\n\t"
        "vmovdqu     %%ymm0, 0(%[out])\n\t"
        "vmovdqu     %%ymm1, 32(%[out])\n\t"
        "vmovdqu     %%ymm7, 64(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [out] "r"(out), [idx] "r"(idx), [one] "r"(one)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7", "cc", "memory"
    );
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_ct_select_48b_avx2(uint64_t *out,
                                   const uint64_t *tbl,
                                   uint64_t idx,
                                   uint64_t count) {
    uint64_t one = 1u;
    const uint64_t *p = tbl;
    uint64_t n = count;
    __asm__ volatile (
        "vpxor       %%ymm0, %%ymm0, %%ymm0\n\t"
        "vpxor       %%xmm1, %%xmm1, %%xmm1\n\t"
        "vmovq       %[idx], %%xmm2\n\t"
        "vpbroadcastq %%xmm2, %%ymm2\n\t"
        "vpxor       %%ymm3, %%ymm3, %%ymm3\n\t"
        "vmovq       %[one], %%xmm4\n\t"
        "vpbroadcastq %%xmm4, %%ymm4\n\t"
        "1:\n\t"
        "vpcmpeqq    %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand       0(%[p]), %%ymm5, %%ymm6\n\t"
        "vpor        %%ymm6, %%ymm0, %%ymm0\n\t"
        "vpand       32(%[p]), %%xmm5, %%xmm6\n\t"
        "vpor        %%xmm6, %%xmm1, %%xmm1\n\t"
        "vpaddq      %%ymm4, %%ymm3, %%ymm3\n\t"
        "addq        $48, %[p]\n\t"
        "decq        %[n]\n\t"
        "jnz         1b\n\t"
        "vmovdqu     %%ymm0, 0(%[out])\n\t"
        "vmovdqu     %%xmm1, 32(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [out] "r"(out), [idx] "r"(idx), [one] "r"(one)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "cc", "memory"
    );
}
#endif /* uECC_X64_CAN_AVX2 */

#if !uECC_X64_STATIC_AVX2
uECC_MAYBE_UNUSED
static void x64_ct_select_64b_sse2(uint64_t *out,
                                   const uint64_t *tbl,
                                   uint64_t idx,
                                   uint64_t count) {
    uint32_t idx32 = (uint32_t)idx, one32 = 1u;
    const uint64_t *p = tbl;
    uint64_t n = count;
    __asm__ volatile (
        "pxor    %%xmm0, %%xmm0\n\t"
        "pxor    %%xmm1, %%xmm1\n\t"
        "pxor    %%xmm2, %%xmm2\n\t"
        "pxor    %%xmm3, %%xmm3\n\t"
        "movd    %[idx], %%xmm4\n\t"
        "pshufd  $0, %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[one], %%xmm6\n\t"
        "pshufd  $0, %%xmm6, %%xmm6\n\t"
        "1:\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm0\n\t"
        "movdqu  16(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm1\n\t"
        "movdqu  32(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm2\n\t"
        "movdqu  48(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm3\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "addq    $64, %[p]\n\t"
        "decq    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[out])\n\t"
        "movdqu  %%xmm1, 16(%[out])\n\t"
        "movdqu  %%xmm2, 32(%[out])\n\t"
        "movdqu  %%xmm3, 48(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [out] "r"(out), [idx] "r"(idx32), [one] "r"(one32)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
          "cc", "memory"
    );
}

uECC_MAYBE_UNUSED
static void x64_ct_select_96b_sse2(uint64_t *out,
                                   const uint64_t *tbl,
                                   uint64_t idx,
                                   uint64_t count) {
    uint32_t idx32 = (uint32_t)idx, one32 = 1u;
    const uint64_t *p = tbl;
    uint64_t n = count;
    __asm__ volatile (
        "pxor    %%xmm0, %%xmm0\n\t"
        "pxor    %%xmm1, %%xmm1\n\t"
        "pxor    %%xmm2, %%xmm2\n\t"
        "pxor    %%xmm3, %%xmm3\n\t"
        "pxor    %%xmm9, %%xmm9\n\t"
        "pxor    %%xmm10, %%xmm10\n\t"
        "movd    %[idx], %%xmm4\n\t"
        "pshufd  $0, %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[one], %%xmm6\n\t"
        "pshufd  $0, %%xmm6, %%xmm6\n\t"
        "1:\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm0\n\t"
        "movdqu  16(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm1\n\t"
        "movdqu  32(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm2\n\t"
        "movdqu  48(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm3\n\t"
        "movdqu  64(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm9\n\t"
        "movdqu  80(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm10\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "addq    $96, %[p]\n\t"
        "decq    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[out])\n\t"
        "movdqu  %%xmm1, 16(%[out])\n\t"
        "movdqu  %%xmm2, 32(%[out])\n\t"
        "movdqu  %%xmm3, 48(%[out])\n\t"
        "movdqu  %%xmm9, 64(%[out])\n\t"
        "movdqu  %%xmm10, 80(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [out] "r"(out), [idx] "r"(idx32), [one] "r"(one32)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
          "xmm9", "xmm10", "cc", "memory"
    );
}

uECC_MAYBE_UNUSED
static void x64_ct_select_48b_sse2(uint64_t *out,
                                   const uint64_t *tbl,
                                   uint64_t idx,
                                   uint64_t count) {
    uint32_t idx32 = (uint32_t)idx, one32 = 1u;
    const uint64_t *p = tbl;
    uint64_t n = count;
    __asm__ volatile (
        "pxor    %%xmm0, %%xmm0\n\t"
        "pxor    %%xmm1, %%xmm1\n\t"
        "pxor    %%xmm2, %%xmm2\n\t"
        "movd    %[idx], %%xmm4\n\t"
        "pshufd  $0, %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[one], %%xmm6\n\t"
        "pshufd  $0, %%xmm6, %%xmm6\n\t"
        "1:\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm0\n\t"
        "movdqu  16(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm1\n\t"
        "movdqu  32(%[p]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm2\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "addq    $48, %[p]\n\t"
        "decq    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[out])\n\t"
        "movdqu  %%xmm1, 16(%[out])\n\t"
        "movdqu  %%xmm2, 32(%[out])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [out] "r"(out), [idx] "r"(idx32), [one] "r"(one32)
        : "xmm0", "xmm1", "xmm2", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
          "cc", "memory"
    );
}
#endif /* !uECC_X64_STATIC_AVX2 */

uECC_MAYBE_UNUSED
static void x64_ct_select_64b(uint64_t *out, const uint64_t *tbl, uint64_t idx, uint64_t count) {
#if uECC_X64_STATIC_AVX2
    x64_ct_select_64b_avx2(out, tbl, idx, count);
#elif uECC_X64_CAN_AVX2
    if (uECC_X64_HAS_AVX2()) { x64_ct_select_64b_avx2(out, tbl, idx, count); }
    else { x64_ct_select_64b_sse2(out, tbl, idx, count); }
#else
    x64_ct_select_64b_sse2(out, tbl, idx, count);
#endif
}

uECC_MAYBE_UNUSED
static void x64_ct_select_96b(uint64_t *out, const uint64_t *tbl, uint64_t idx, uint64_t count) {
#if uECC_X64_STATIC_AVX2
    x64_ct_select_96b_avx2(out, tbl, idx, count);
#elif uECC_X64_CAN_AVX2
    if (uECC_X64_HAS_AVX2()) { x64_ct_select_96b_avx2(out, tbl, idx, count); }
    else { x64_ct_select_96b_sse2(out, tbl, idx, count); }
#else
    x64_ct_select_96b_sse2(out, tbl, idx, count);
#endif
}

uECC_MAYBE_UNUSED
static void x64_ct_select_48b(uint64_t *out, const uint64_t *tbl, uint64_t idx, uint64_t count) {
#if uECC_X64_STATIC_AVX2
    x64_ct_select_48b_avx2(out, tbl, idx, count);
#elif uECC_X64_CAN_AVX2
    if (uECC_X64_HAS_AVX2()) { x64_ct_select_48b_avx2(out, tbl, idx, count); }
    else { x64_ct_select_48b_sse2(out, tbl, idx, count); }
#else
    x64_ct_select_48b_sse2(out, tbl, idx, count);
#endif
}

/* ============================================================================
   Constant-time conditional swap: ct_cswap (AVX2 + SSE2)
   ============================================================================ */

#if uECC_X64_CAN_AVX2
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_cswap_32b_avx2(uint64_t *a, uint64_t *b, uint64_t mask) {
    __asm__ volatile (
        "vmovq        %[m], %%xmm0\n\t"
        "vpbroadcastq %%xmm0, %%ymm0\n\t"
        "vmovdqu      0(%[a]), %%ymm1\n\t"
        "vmovdqu      0(%[b]), %%ymm2\n\t"
        "vpxor        %%ymm1, %%ymm2, %%ymm3\n\t"
        "vpand        %%ymm0, %%ymm3, %%ymm3\n\t"
        "vpxor        %%ymm3, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm3, %%ymm2, %%ymm2\n\t"
        "vmovdqu      %%ymm1, 0(%[a])\n\t"
        "vmovdqu      %%ymm2, 0(%[b])\n\t"
        :
        : [a] "r"(a), [b] "r"(b), [m] "r"(mask)
        : "ymm0", "ymm1", "ymm2", "ymm3", "memory"
    );
}
#endif

#if uECC_X64_ASM
#if !uECC_PTR_SWAP
#if uECC_X64_CAN_AVX2

uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_cswap_64b_avx2(uint64_t *a, uint64_t *b, uint64_t mask) {
    __asm__ volatile (
        "vmovq        %[m], %%xmm0\n\t"
        "vpbroadcastq %%xmm0, %%ymm0\n\t"
        "vmovdqu      0(%[a]), %%ymm1\n\t"
        "vmovdqu      0(%[b]), %%ymm2\n\t"
        "vmovdqu      32(%[a]), %%ymm4\n\t"
        "vmovdqu      32(%[b]), %%ymm5\n\t"
        "vpxor        %%ymm1, %%ymm2, %%ymm3\n\t"
        "vpxor        %%ymm4, %%ymm5, %%ymm6\n\t"
        "vpand        %%ymm0, %%ymm3, %%ymm3\n\t"
        "vpand        %%ymm0, %%ymm6, %%ymm6\n\t"
        "vpxor        %%ymm3, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm3, %%ymm2, %%ymm2\n\t"
        "vpxor        %%ymm6, %%ymm4, %%ymm4\n\t"
        "vpxor        %%ymm6, %%ymm5, %%ymm5\n\t"
        "vmovdqu      %%ymm1, 0(%[a])\n\t"
        "vmovdqu      %%ymm2, 0(%[b])\n\t"
        "vmovdqu      %%ymm4, 32(%[a])\n\t"
        "vmovdqu      %%ymm5, 32(%[b])\n\t"
        : 
        : [a] "r"(a), [b] "r"(b), [m] "r"(mask)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "memory"
    );
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_cswap_96b_avx2(uint64_t *a, uint64_t *b, uint64_t mask) {
    __asm__ volatile (
        "vmovq        %[m], %%xmm0\n\t"
        "vpbroadcastq %%xmm0, %%ymm0\n\t"
        "vmovdqu      0(%[a]), %%ymm1\n\t"
        "vmovdqu      0(%[b]), %%ymm2\n\t"
        "vpxor        %%ymm1, %%ymm2, %%ymm3\n\t"
        "vpand        %%ymm0, %%ymm3, %%ymm3\n\t"
        "vpxor        %%ymm3, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm3, %%ymm2, %%ymm2\n\t"
        "vmovdqu      %%ymm1, 0(%[a])\n\t"
        "vmovdqu      %%ymm2, 0(%[b])\n\t"
        "vmovdqu      32(%[a]), %%ymm1\n\t"
        "vmovdqu      32(%[b]), %%ymm2\n\t"
        "vpxor        %%ymm1, %%ymm2, %%ymm3\n\t"
        "vpand        %%ymm0, %%ymm3, %%ymm3\n\t"
        "vpxor        %%ymm3, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm3, %%ymm2, %%ymm2\n\t"
        "vmovdqu      %%ymm1, 32(%[a])\n\t"
        "vmovdqu      %%ymm2, 32(%[b])\n\t"
        "vmovdqu      64(%[a]), %%ymm1\n\t"
        "vmovdqu      64(%[b]), %%ymm2\n\t"
        "vpxor        %%ymm1, %%ymm2, %%ymm3\n\t"
        "vpand        %%ymm0, %%ymm3, %%ymm3\n\t"
        "vpxor        %%ymm3, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm3, %%ymm2, %%ymm2\n\t"
        "vmovdqu      %%ymm1, 64(%[a])\n\t"
        "vmovdqu      %%ymm2, 64(%[b])\n\t"
        : 
        : [a] "r"(a), [b] "r"(b), [m] "r"(mask)
        : "ymm0", "ymm1", "ymm2", "ymm3", "memory"
    );
}
#endif /* uECC_X64_CAN_AVX2 */

uECC_MAYBE_UNUSED
static void ct_cswap(uECC_word_t *a,
                     uECC_word_t *b,
                     uECC_word_t swap,
                     wordcount_t num_words) {
    uint64_t sw = (uint64_t)swap;
    uint64_t mask;
    uECC_BARRIER_R(sw);
    mask = (uint64_t)0 - sw;
    uECC_BARRIER_G(mask);
#if uECC_X64_CAN_AVX2
    if (uECC_X64_HAS_AVX2()) {
        if (num_words == 8) { x64_cswap_64b_avx2(a, b, mask); return; }
        if (num_words == 4) { x64_cswap_32b_avx2(a, b, mask); return; }
        if (num_words == 12) { x64_cswap_96b_avx2(a, b, mask); return; }
    }
#endif
    /* Baseline SSE2 swap (2 words per step) + scalar tail. */
    {
        wordcount_t i = 0;
        for (; i + 2 <= num_words; i += 2) {
            __asm__ volatile (
                "movq       %[m], %%xmm0\n\t"
                "punpcklqdq %%xmm0, %%xmm0\n\t"
                "movdqu     (%[pa]), %%xmm1\n\t"
                "movdqu     (%[pb]), %%xmm2\n\t"
                "movdqa     %%xmm1, %%xmm3\n\t"
                "pxor       %%xmm2, %%xmm3\n\t"
                "pand       %%xmm0, %%xmm3\n\t"
                "pxor       %%xmm3, %%xmm1\n\t"
                "pxor       %%xmm3, %%xmm2\n\t"
                "movdqu     %%xmm1, (%[pa])\n\t"
                "movdqu     %%xmm2, (%[pb])\n\t"
                :
                : [pa] "r"(a + i), [pb] "r"(b + i), [m] "r"(mask)
                : "xmm0", "xmm1", "xmm2", "xmm3", "memory"
            );
        }
        for (; i < num_words; ++i) {
            uint64_t t = (a[i] ^ b[i]) & mask;
            a[i] ^= t;
            b[i] ^= t;
        }
    }
}
#define asm_ct_cswap 1
#endif /* !uECC_PTR_SWAP */

/* ============================================================================
   Constant-time Weierstrass comb & windowed RAM table selection (AVX2 + SSE2)
   ============================================================================ */

#if uECC_HAS_WEIERSTRASS && uECC_FIXED_BASE_COMB
#define uECC_COMB_SELECT_CONTIG 1
uECC_MAYBE_UNUSED
static void ct_select_comb_point(uECC_word_t *out,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t bn = (uECC_word_t)neg;
    uECC_word_t nmask;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    uECC_word_t *oy = out + nw_u;
    unsigned j;
    uECC_BARRIER_R(bn);
    nmask = (uECC_word_t)0 - bn;

    if (nw == 4) {
        x64_ct_select_64b(out, tbl, (uint64_t)idx, (uint64_t)uECC_COMB_PTS);
    } else if (nw == 6) {
        x64_ct_select_96b(out, tbl, (uint64_t)idx, (uint64_t)uECC_COMB_PTS);
    } else if (nw == 3) {
        x64_ct_select_48b(out, tbl, (uint64_t)idx, (uint64_t)uECC_COMB_PTS);
    } else {
        unsigned n2 = 2u * nw_u;
        uint8_t m;
        for (j = 0; j < n2; ++j) { out[j] = 0; }
        for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
            uint64_t mk = ct_eq_mask(m, idx);
            for (j = 0; j < n2; ++j) {
                out[j] |= tbl[(unsigned)m * n2 + j] & mk;
            }
        }
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#define asm_ct_select_comb_point 1
#endif /* uECC_HAS_WEIERSTRASS && uECC_FIXED_BASE_COMB */

#if uECC_HAS_WEIERSTRASS && uECC_MULT_WINDOW
#if uECC_X64_CAN_AVX2
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_ct_select_ram_4w_avx2(uint64_t *ox,
                                      uint64_t *oy,
                                      const uint64_t *point,
                                      const uint64_t *tab_x,
                                      const uint64_t *tab_y,
                                      uint64_t idx,
                                      uint64_t num_pts) {
    uint64_t one = 1u;
    const uint64_t *px = tab_x;
    const uint64_t *py = tab_y;
    uint64_t n = num_pts;
    __asm__ volatile (
        "vmovq        %[idx], %%xmm2\n\t"
        "vpbroadcastq %%xmm2, %%ymm2\n\t"
        "vpxor        %%ymm3, %%ymm3, %%ymm3\n\t"
        "vmovq        %[one], %%xmm4\n\t"
        "vpbroadcastq %%xmm4, %%ymm4\n\t"
        /* Entry 0: point[0..3] (x) and point[4..7] (y) */
        "vpcmpeqq     %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand        0(%[pt]), %%ymm5, %%ymm0\n\t"
        "vpand        32(%[pt]), %%ymm5, %%ymm1\n\t"
        "vpaddq       %%ymm4, %%ymm3, %%ymm3\n\t"
        "1:\n\t"
        "vpcmpeqq     %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand        0(%[px]), %%ymm5, %%ymm6\n\t"
        "vpor         %%ymm6, %%ymm0, %%ymm0\n\t"
        "vpand        0(%[py]), %%ymm5, %%ymm6\n\t"
        "vpor         %%ymm6, %%ymm1, %%ymm1\n\t"
        "vpaddq       %%ymm4, %%ymm3, %%ymm3\n\t"
        "addq         $32, %[px]\n\t"
        "addq         $32, %[py]\n\t"
        "decq         %[n]\n\t"
        "jnz          1b\n\t"
        "vmovdqu      %%ymm0, 0(%[ox])\n\t"
        "vmovdqu      %%ymm1, 0(%[oy])\n\t"
        : [px] "+&r"(px), [py] "+&r"(py), [n] "+&r"(n)
        : [ox] "r"(ox), [oy] "r"(oy), [pt] "r"(point), [idx] "r"(idx), [one] "r"(one)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "cc", "memory"
    );
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_ct_select_ram_6w_avx2(uint64_t *ox,
                                      uint64_t *oy,
                                      const uint64_t *point,
                                      const uint64_t *tab_x,
                                      const uint64_t *tab_y,
                                      uint64_t idx,
                                      uint64_t num_pts) {
    uint64_t one = 1u;
    const uint64_t *px = tab_x;
    const uint64_t *py = tab_y;
    uint64_t n = num_pts;
    __asm__ volatile (
        "vmovq        %[idx], %%xmm2\n\t"
        "vpbroadcastq %%xmm2, %%ymm2\n\t"
        "vpxor        %%ymm3, %%ymm3, %%ymm3\n\t"
        "vmovq        %[one], %%xmm4\n\t"
        "vpbroadcastq %%xmm4, %%ymm4\n\t"
        "vpcmpeqq     %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand        0(%[pt]), %%ymm5, %%ymm0\n\t"
        "vpand        32(%[pt]), %%xmm5, %%xmm1\n\t"
        "vpand        48(%[pt]), %%ymm5, %%ymm7\n\t"
        "vpand        80(%[pt]), %%xmm5, %%xmm8\n\t"
        "vpaddq       %%ymm4, %%ymm3, %%ymm3\n\t"
        "1:\n\t"
        "vpcmpeqq     %%ymm2, %%ymm3, %%ymm5\n\t"
        "vpand        0(%[px]), %%ymm5, %%ymm6\n\t"
        "vpor         %%ymm6, %%ymm0, %%ymm0\n\t"
        "vpand        32(%[px]), %%xmm5, %%xmm6\n\t"
        "vpor         %%xmm6, %%xmm1, %%xmm1\n\t"
        "vpand        0(%[py]), %%ymm5, %%ymm6\n\t"
        "vpor         %%ymm6, %%ymm7, %%ymm7\n\t"
        "vpand        32(%[py]), %%xmm5, %%xmm6\n\t"
        "vpor         %%xmm6, %%xmm8, %%xmm8\n\t"
        "vpaddq       %%ymm4, %%ymm3, %%ymm3\n\t"
        "addq         $48, %[px]\n\t"
        "addq         $48, %[py]\n\t"
        "decq         %[n]\n\t"
        "jnz          1b\n\t"
        "vmovdqu      %%ymm0, 0(%[ox])\n\t"
        "vmovdqu      %%xmm1, 32(%[ox])\n\t"
        "vmovdqu      %%ymm7, 0(%[oy])\n\t"
        "vmovdqu      %%xmm8, 32(%[oy])\n\t"
        : [px] "+&r"(px), [py] "+&r"(py), [n] "+&r"(n)
        : [ox] "r"(ox), [oy] "r"(oy), [pt] "r"(point), [idx] "r"(idx), [one] "r"(one)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7", "ymm8",
          "cc", "memory"
    );
}
#endif /* uECC_X64_CAN_AVX2 */

#if !uECC_X64_STATIC_AVX2
uECC_MAYBE_UNUSED
static void x64_ct_select_ram_4w_sse2(uint64_t *ox,
                                      uint64_t *oy,
                                      const uint64_t *point,
                                      const uint64_t *tab_x,
                                      const uint64_t *tab_y,
                                      uint64_t idx,
                                      uint64_t num_pts) {
    uint32_t idx32 = (uint32_t)idx, one32 = 1u;
    const uint64_t *px = tab_x;
    const uint64_t *py = tab_y;
    uint64_t n = num_pts;
    __asm__ volatile (
        "movd    %[idx], %%xmm4\n\t"
        "pshufd  $0, %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[one], %%xmm6\n\t"
        "pshufd  $0, %%xmm6, %%xmm6\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[pt]), %%xmm0\n\t"
        "pand    %%xmm7, %%xmm0\n\t"
        "movdqu  16(%[pt]), %%xmm1\n\t"
        "pand    %%xmm7, %%xmm1\n\t"
        "movdqu  32(%[pt]), %%xmm2\n\t"
        "pand    %%xmm7, %%xmm2\n\t"
        "movdqu  48(%[pt]), %%xmm3\n\t"
        "pand    %%xmm7, %%xmm3\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "1:\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[px]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm0\n\t"
        "movdqu  16(%[px]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm1\n\t"
        "movdqu  0(%[py]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm2\n\t"
        "movdqu  16(%[py]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm3\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "addq    $32, %[px]\n\t"
        "addq    $32, %[py]\n\t"
        "decq    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[ox])\n\t"
        "movdqu  %%xmm1, 16(%[ox])\n\t"
        "movdqu  %%xmm2, 0(%[oy])\n\t"
        "movdqu  %%xmm3, 16(%[oy])\n\t"
        : [px] "+&r"(px), [py] "+&r"(py), [n] "+&r"(n)
        : [ox] "r"(ox), [oy] "r"(oy), [pt] "r"(point), [idx] "r"(idx32), [one] "r"(one32)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
          "cc", "memory"
    );
}
uECC_MAYBE_UNUSED
static void x64_ct_select_ram_6w_sse2(uint64_t *ox,
                                      uint64_t *oy,
                                      const uint64_t *point,
                                      const uint64_t *tab_x,
                                      const uint64_t *tab_y,
                                      uint64_t idx,
                                      uint64_t num_pts) {
    uint32_t idx32 = (uint32_t)idx, one32 = 1u;
    const uint64_t *px = tab_x;
    const uint64_t *py = tab_y;
    uint64_t n = num_pts;
    __asm__ volatile (
        "movd    %[idx], %%xmm4\n\t"
        "pshufd  $0, %%xmm4, %%xmm4\n\t"
        "pxor    %%xmm5, %%xmm5\n\t"
        "movd    %[one], %%xmm6\n\t"
        "pshufd  $0, %%xmm6, %%xmm6\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[pt]), %%xmm0\n\t"
        "pand    %%xmm7, %%xmm0\n\t"
        "movdqu  16(%[pt]), %%xmm1\n\t"
        "pand    %%xmm7, %%xmm1\n\t"
        "movdqu  32(%[pt]), %%xmm2\n\t"
        "pand    %%xmm7, %%xmm2\n\t"
        "movdqu  48(%[pt]), %%xmm3\n\t"
        "pand    %%xmm7, %%xmm3\n\t"
        "movdqu  64(%[pt]), %%xmm9\n\t"
        "pand    %%xmm7, %%xmm9\n\t"
        "movdqu  80(%[pt]), %%xmm10\n\t"
        "pand    %%xmm7, %%xmm10\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "1:\n\t"
        "movdqa  %%xmm5, %%xmm7\n\t"
        "pcmpeqd %%xmm4, %%xmm7\n\t"
        "movdqu  0(%[px]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm0\n\t"
        "movdqu  16(%[px]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm1\n\t"
        "movdqu  32(%[px]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm2\n\t"
        "movdqu  0(%[py]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm3\n\t"
        "movdqu  16(%[py]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm9\n\t"
        "movdqu  32(%[py]), %%xmm8\n\t"
        "pand    %%xmm7, %%xmm8\n\t"
        "por     %%xmm8, %%xmm10\n\t"
        "paddd   %%xmm6, %%xmm5\n\t"
        "addq    $48, %[px]\n\t"
        "addq    $48, %[py]\n\t"
        "decq    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqu  %%xmm0, 0(%[ox])\n\t"
        "movdqu  %%xmm1, 16(%[ox])\n\t"
        "movdqu  %%xmm2, 32(%[ox])\n\t"
        "movdqu  %%xmm3, 0(%[oy])\n\t"
        "movdqu  %%xmm9, 16(%[oy])\n\t"
        "movdqu  %%xmm10, 32(%[oy])\n\t"
        : [px] "+&r"(px), [py] "+&r"(py), [n] "+&r"(n)
        : [ox] "r"(ox), [oy] "r"(oy), [pt] "r"(point), [idx] "r"(idx32), [one] "r"(one32)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
          "xmm9", "xmm10", "cc", "memory"
    );
}
#endif /* !uECC_X64_STATIC_AVX2 */

uECC_MAYBE_UNUSED
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t bn = (uECC_word_t)neg;
    uECC_word_t nmask;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uint64_t num_pts = (uint64_t)((1u << (uECC_MULT_WINDOW - 1)) - 1u);
    uECC_BARRIER_R(bn);
    nmask = (uECC_word_t)0 - bn;

    if (nw == 4) {
#if uECC_X64_STATIC_AVX2
        x64_ct_select_ram_4w_avx2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
#elif uECC_X64_CAN_AVX2
        if (uECC_X64_HAS_AVX2()) {
            x64_ct_select_ram_4w_avx2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
        } else {
            x64_ct_select_ram_4w_sse2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
        }
#else
        x64_ct_select_ram_4w_sse2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
#endif
    } else if (nw == 6) {
#if uECC_X64_STATIC_AVX2
        x64_ct_select_ram_6w_avx2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
#elif uECC_X64_CAN_AVX2
        if (uECC_X64_HAS_AVX2()) {
            x64_ct_select_ram_6w_avx2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
        } else {
            x64_ct_select_ram_6w_sse2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
        }
#else
        x64_ct_select_ram_6w_sse2(ox, oy, point, tab_x, tab_y, (uint64_t)idx, num_pts);
#endif
    } else {
        uint8_t m;
        uint64_t mk0 = ct_eq_mask(0u, idx);
        for (j = 0; j < nw_u; ++j) {
            ox[j] = point[j] & mk0;
            oy[j] = point[nw_u + j] & mk0;
        }
        for (m = 0; m < (uint8_t)num_pts; ++m) {
            uint64_t mk = ct_eq_mask((uint8_t)(m + 1u), idx);
            for (j = 0; j < nw_u; ++j) {
                ox[j] |= tab_x[(unsigned)m * nw_u + j] & mk;
                oy[j] |= tab_y[(unsigned)m * nw_u + j] & mk;
            }
        }
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#define asm_ct_select_ram_point 1
#endif /* uECC_HAS_WEIERSTRASS && uECC_MULT_WINDOW */
#endif /* uECC_X64_ASM */

#endif /* _UECC_ASM_X64_SIMD_H_ */
