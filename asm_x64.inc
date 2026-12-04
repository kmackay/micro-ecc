/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* x86-64 (64-bit word) inline assembly optimizations for micro-ecc.
   Provides both baseline x86-64 (mulq/addq/adcq/cmov/SSE2) and BMI2+ADX
   (mulx/adcx/adox, selected statically under -mbmi2 -madx or dynamically via
   asm_x64_cpuid.inc runtime dispatch) implementations for:
   - uECC_vli_add / uECC_vli_sub / uECC_vli_modAdd / uECC_vli_modSub (3, 4, 6 words;
     zero-spill XMM staging for 6-word modular add/sub)
   - vli_modHalf (3, 4, 6 words via shrdq/cmov)
   - uECC_vli_mult / uECC_vli_square (3, 4, 6 words)
   - uECC_vli_mont_redc / uECC_vli_mont_mult (4-word and fused CIOS 6-word for Brainpool)
   - Fused field mult/square and fast reduction for secp256r1 (Montgomery CIOS),
     secp256k1 (Crandall), secp384r1, plus native 64-bit fast reduction for
     secp160r1, secp192r1, and secp224r1. */

#ifndef _UECC_ASM_X64_H_
#define _UECC_ASM_X64_H_

#ifndef uECC_X64_USE_ADX
    #if defined(__BMI2__) && defined(__ADX__)
        #define uECC_X64_USE_ADX 1
    #else
        #define uECC_X64_USE_ADX 0
    #endif
#endif

#define uECC_X64_NEED_3 (uECC_SUPPORTS_160 || uECC_SUPPORTS_192 || uECC_ENABLE_VLI_API)
#define uECC_X64_NEED_4 (uECC_SUPPORTS_224 || uECC_SUPPORTS_256 || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD)
#define uECC_X64_NEED_6 (uECC_SUPPORTS_384 || uECC_ENABLE_VLI_API)

typedef uint64_t x64_w3_t[3];
typedef uint64_t x64_w4_t[4];
typedef uint64_t x64_w6_t[6];
typedef uint64_t x64_w8_t[8];
typedef uint64_t x64_w12_t[12];

#if uECC_MULTI_CURVE || uECC_ENABLE_VLI_API
    #define uECC_X64_MULTI_NOINLINE uECC_CT_NOINLINE
#else
    #define uECC_X64_MULTI_NOINLINE
#endif

/* ============================================================================
   Addition and subtraction: uECC_vli_add / uECC_vli_sub (constant-time)
   ============================================================================ */

uECC_X64_MULTI_NOINLINE uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                                            const uECC_word_t *left,
                                                            const uECC_word_t *right,
                                                            wordcount_t num_words) {
#if uECC_X64_NEED_4
    if (num_words == 4) {
        uint64_t t0, t1, t2, t3, c;
        __asm__ volatile (
            "movq   0(%[l]), %[t0]\n\t"
            "addq   0(%[r]), %[t0]\n\t"
            "movq   8(%[l]), %[t1]\n\t"
            "adcq   8(%[r]), %[t1]\n\t"
            "movq   16(%[l]), %[t2]\n\t"
            "adcq   16(%[r]), %[t2]\n\t"
            "movq   24(%[l]), %[t3]\n\t"
            "adcq   24(%[r]), %[t3]\n\t"
            "movl   $0, %k[c]\n\t"
            "adcq   $0, %[c]\n\t"
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3), [c] "=&r"(c)
            : [l] "r"(left), [r] "r"(right)
            : "cc", "memory"
        );
        result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
        return c;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
        uint64_t t0, t1, t2, t3, t4, t5, c;
        __asm__ volatile (
            "movq   0(%[l]), %[t0]\n\t"
            "addq   0(%[r]), %[t0]\n\t"
            "movq   8(%[l]), %[t1]\n\t"
            "adcq   8(%[r]), %[t1]\n\t"
            "movq   16(%[l]), %[t2]\n\t"
            "adcq   16(%[r]), %[t2]\n\t"
            "movq   24(%[l]), %[t3]\n\t"
            "adcq   24(%[r]), %[t3]\n\t"
            "movq   32(%[l]), %[t4]\n\t"
            "adcq   32(%[r]), %[t4]\n\t"
            "movq   40(%[l]), %[t5]\n\t"
            "adcq   40(%[r]), %[t5]\n\t"
            "movl   $0, %k[c]\n\t"
            "adcq   $0, %[c]\n\t"
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
              [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5), [c] "=&r"(c)
            : [l] "r"(left), [r] "r"(right)
            : "cc", "memory"
        );
        result[0] = t0; result[1] = t1; result[2] = t2;
        result[3] = t3; result[4] = t4; result[5] = t5;
        return c;
    }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) {
        uint64_t t0, t1, t2, c;
        __asm__ volatile (
            "movq   0(%[l]), %[t0]\n\t"
            "addq   0(%[r]), %[t0]\n\t"
            "movq   8(%[l]), %[t1]\n\t"
            "adcq   8(%[r]), %[t1]\n\t"
            "movq   16(%[l]), %[t2]\n\t"
            "adcq   16(%[r]), %[t2]\n\t"
            "movl   $0, %k[c]\n\t"
            "adcq   $0, %[c]\n\t"
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [c] "=&r"(c)
            : [l] "r"(left), [r] "r"(right)
            : "cc", "memory"
        );
        result[0] = t0; result[1] = t1; result[2] = t2;
        return c;
    }
#endif
    {
        uECC_word_t carry = 0;
        wordcount_t i;
        for (i = 0; i < num_words; ++i) {
#if SUPPORTS_INT128
            uECC_dword_t sum = (uECC_dword_t)left[i] + right[i] + carry;
            result[i] = (uECC_word_t)sum;
            carry = (uECC_word_t)(sum >> 64);
#else
            uECC_word_t a = left[i], b = right[i];
            uECC_word_t s1 = a + b;
            uECC_word_t s2 = s1 + carry;
            carry = (uECC_word_t)(s1 < a) + (uECC_word_t)(s2 < s1);
            result[i] = s2;
#endif
        }
        return carry;
    }
}
#define asm_add 1

uECC_X64_MULTI_NOINLINE uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                                            const uECC_word_t *left,
                                                            const uECC_word_t *right,
                                                            wordcount_t num_words) {
#if uECC_X64_NEED_4
    if (num_words == 4) {
        uint64_t t0, t1, t2, t3, b;
        __asm__ volatile (
            "movq   0(%[l]), %[t0]\n\t"
            "subq   0(%[r]), %[t0]\n\t"
            "movq   8(%[l]), %[t1]\n\t"
            "sbbq   8(%[r]), %[t1]\n\t"
            "movq   16(%[l]), %[t2]\n\t"
            "sbbq   16(%[r]), %[t2]\n\t"
            "movq   24(%[l]), %[t3]\n\t"
            "sbbq   24(%[r]), %[t3]\n\t"
            "movl   $0, %k[b]\n\t"
            "adcq   $0, %[b]\n\t"
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3), [b] "=&r"(b)
            : [l] "r"(left), [r] "r"(right)
            : "cc", "memory"
        );
        result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
        return b;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
        uint64_t t0, t1, t2, t3, t4, t5, b;
        __asm__ volatile (
            "movq   0(%[l]), %[t0]\n\t"
            "subq   0(%[r]), %[t0]\n\t"
            "movq   8(%[l]), %[t1]\n\t"
            "sbbq   8(%[r]), %[t1]\n\t"
            "movq   16(%[l]), %[t2]\n\t"
            "sbbq   16(%[r]), %[t2]\n\t"
            "movq   24(%[l]), %[t3]\n\t"
            "sbbq   24(%[r]), %[t3]\n\t"
            "movq   32(%[l]), %[t4]\n\t"
            "sbbq   32(%[r]), %[t4]\n\t"
            "movq   40(%[l]), %[t5]\n\t"
            "sbbq   40(%[r]), %[t5]\n\t"
            "movl   $0, %k[b]\n\t"
            "adcq   $0, %[b]\n\t"
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
              [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5), [b] "=&r"(b)
            : [l] "r"(left), [r] "r"(right)
            : "cc", "memory"
        );
        result[0] = t0; result[1] = t1; result[2] = t2;
        result[3] = t3; result[4] = t4; result[5] = t5;
        return b;
    }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) {
        uint64_t t0, t1, t2, b;
        __asm__ volatile (
            "movq   0(%[l]), %[t0]\n\t"
            "subq   0(%[r]), %[t0]\n\t"
            "movq   8(%[l]), %[t1]\n\t"
            "sbbq   8(%[r]), %[t1]\n\t"
            "movq   16(%[l]), %[t2]\n\t"
            "sbbq   16(%[r]), %[t2]\n\t"
            "movl   $0, %k[b]\n\t"
            "adcq   $0, %[b]\n\t"
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [b] "=&r"(b)
            : [l] "r"(left), [r] "r"(right)
            : "cc", "memory"
        );
        result[0] = t0; result[1] = t1; result[2] = t2;
        return b;
    }
#endif
    {
        uECC_word_t borrow = 0;
        wordcount_t i;
        for (i = 0; i < num_words; ++i) {
#if SUPPORTS_INT128
            uECC_dword_t diff = (uECC_dword_t)left[i] - right[i] - borrow;
            result[i] = (uECC_word_t)diff;
            borrow = (uECC_word_t)(diff >> 64) & 1u;
#else
            uECC_word_t a = left[i], b = right[i];
            uECC_word_t d1 = a - b;
            uECC_word_t d2 = d1 - borrow;
            borrow = (uECC_word_t)(a < b) + (uECC_word_t)(d1 < d2);
            result[i] = d2;
#endif
        }
        return borrow;
    }
}
#define asm_sub 1

/* ============================================================================
   Modular addition, subtraction, and halving (zero-spill XMM for 6-word)
   ============================================================================ */

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API

#if uECC_ENABLE_VLI_API
uECC_NOINLINE
#endif
uECC_X64_MULTI_NOINLINE uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        const uECC_word_t *right,
                                                        const uECC_word_t *mod,
                                                        wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
#if uECC_X64_NEED_4
    if (num_words == 4) {
        uint64_t s0 = left[0], s1 = left[1], s2 = left[2], s3 = left[3];
        uint64_t d0, d1, d2, d3, c;
        __asm__ volatile (
            "addq   0(%[r]), %[s0]\n\t"
            "adcq   8(%[r]), %[s1]\n\t"
            "adcq   16(%[r]), %[s2]\n\t"
            "adcq   24(%[r]), %[s3]\n\t"
            "movl   $0, %k[c]\n\t"
            "adcq   $0, %[c]\n\t"
            "movq   %[s0], %[d0]\n\t"
            "movq   %[s1], %[d1]\n\t"
            "movq   %[s2], %[d2]\n\t"
            "movq   %[s3], %[d3]\n\t"
            "subq   0(%[m]), %[d0]\n\t"
            "sbbq   8(%[m]), %[d1]\n\t"
            "sbbq   16(%[m]), %[d2]\n\t"
            "sbbq   24(%[m]), %[d3]\n\t"
            "sbbq   $0, %[c]\n\t"
            "cmovcq %[s0], %[d0]\n\t"
            "cmovcq %[s1], %[d1]\n\t"
            "cmovcq %[s2], %[d2]\n\t"
            "cmovcq %[s3], %[d3]\n\t"
            : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2), [s3] "+&r"(s3),
              [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
              [c] "=&r"(c)
            : [r] "r"(right), [m] "r"(mod)
            : "cc", "memory"
        );
        result[0] = d0; result[1] = d1; result[2] = d2; result[3] = d3;
        return;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
        uint64_t d0, d1, d2, d3, d4, d5, t, c;
        __asm__ volatile (
            "movq    0(%[l]), %[d0]\n\t"
            "addq    0(%[r]), %[d0]\n\t"
            "movq    %[d0], %%xmm0\n\t"
            "movq    8(%[l]), %[d1]\n\t"
            "adcq    8(%[r]), %[d1]\n\t"
            "movq    %[d1], %%xmm1\n\t"
            "movq    16(%[l]), %[d2]\n\t"
            "adcq    16(%[r]), %[d2]\n\t"
            "movq    %[d2], %%xmm2\n\t"
            "movq    24(%[l]), %[d3]\n\t"
            "adcq    24(%[r]), %[d3]\n\t"
            "movq    %[d3], %%xmm3\n\t"
            "movq    32(%[l]), %[d4]\n\t"
            "adcq    32(%[r]), %[d4]\n\t"
            "movq    %[d4], %%xmm4\n\t"
            "movq    40(%[l]), %[d5]\n\t"
            "adcq    40(%[r]), %[d5]\n\t"
            "movq    %[d5], %%xmm5\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "subq    0(%[m]), %[d0]\n\t"
            "sbbq    8(%[m]), %[d1]\n\t"
            "sbbq    16(%[m]), %[d2]\n\t"
            "sbbq    24(%[m]), %[d3]\n\t"
            "sbbq    32(%[m]), %[d4]\n\t"
            "sbbq    40(%[m]), %[d5]\n\t"
            "sbbq    $0, %[c]\n\t"
            "movq    %%xmm0, %[t]\n\t"
            "cmovcq  %[t], %[d0]\n\t"
            "movq    %%xmm1, %[t]\n\t"
            "cmovcq  %[t], %[d1]\n\t"
            "movq    %%xmm2, %[t]\n\t"
            "cmovcq  %[t], %[d2]\n\t"
            "movq    %%xmm3, %[t]\n\t"
            "cmovcq  %[t], %[d3]\n\t"
            "movq    %%xmm4, %[t]\n\t"
            "cmovcq  %[t], %[d4]\n\t"
            "movq    %%xmm5, %[t]\n\t"
            "cmovcq  %[t], %[d5]\n\t"
            : [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2),
              [d3] "=&r"(d3), [d4] "=&r"(d4), [d5] "=&r"(d5),
              [t] "=&r"(t), [c] "=&r"(c)
            : [l] "r"(left), [r] "r"(right), [m] "r"(mod)
            : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
        );
        result[0] = d0; result[1] = d1; result[2] = d2;
        result[3] = d3; result[4] = d4; result[5] = d5;
        return;
    }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) {
        uint64_t s0 = left[0], s1 = left[1], s2 = left[2];
        uint64_t d0, d1, d2, c;
        __asm__ volatile (
            "addq   0(%[r]), %[s0]\n\t"
            "adcq   8(%[r]), %[s1]\n\t"
            "adcq   16(%[r]), %[s2]\n\t"
            "movl   $0, %k[c]\n\t"
            "adcq   $0, %[c]\n\t"
            "movq   %[s0], %[d0]\n\t"
            "movq   %[s1], %[d1]\n\t"
            "movq   %[s2], %[d2]\n\t"
            "subq   0(%[m]), %[d0]\n\t"
            "sbbq   8(%[m]), %[d1]\n\t"
            "sbbq   16(%[m]), %[d2]\n\t"
            "sbbq   $0, %[c]\n\t"
            "cmovcq %[s0], %[d0]\n\t"
            "cmovcq %[s1], %[d1]\n\t"
            "cmovcq %[s2], %[d2]\n\t"
            : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2),
              [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2),
              [c] "=&r"(c)
            : [r] "r"(right), [m] "r"(mod)
            : "cc", "memory"
        );
        result[0] = d0; result[1] = d1; result[2] = d2;
        return;
    }
#endif
    {
        uECC_word_t tmp[uECC_MAX_WORDS];
        uECC_word_t carry = uECC_vli_add(result, left, right, num_words);
        uECC_word_t borrow = uECC_vli_sub(tmp, result, mod, num_words);
        uECC_word_t mask = (uECC_word_t)0 - (uECC_word_t)(carry | (borrow ^ 1));
        wordcount_t i;
        uECC_BARRIER_R(mask);
        for (i = 0; i < num_words; ++i) {
            result[i] ^= (result[i] ^ tmp[i]) & mask;
        }
    }
}
#define asm_modAdd 1

#if uECC_ENABLE_VLI_API
uECC_NOINLINE
#endif
uECC_X64_MULTI_NOINLINE uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        const uECC_word_t *right,
                                                        const uECC_word_t *mod,
                                                        wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
#if uECC_X64_NEED_4
    if (num_words == 4) {
        uint64_t s0 = left[0], s1 = left[1], s2 = left[2], s3 = left[3];
        uint64_t d0, d1, d2, d3, c;
        __asm__ volatile (
            "subq    0(%[r]), %[s0]\n\t"
            "sbbq    8(%[r]), %[s1]\n\t"
            "sbbq    16(%[r]), %[s2]\n\t"
            "sbbq    24(%[r]), %[s3]\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "movq    %[s0], %[d0]\n\t"
            "movq    %[s1], %[d1]\n\t"
            "movq    %[s2], %[d2]\n\t"
            "movq    %[s3], %[d3]\n\t"
            "addq    0(%[m]), %[d0]\n\t"
            "adcq    8(%[m]), %[d1]\n\t"
            "adcq    16(%[m]), %[d2]\n\t"
            "adcq    24(%[m]), %[d3]\n\t"
            "testq   %[c], %[c]\n\t"
            "cmovnzq %[d0], %[s0]\n\t"
            "cmovnzq %[d1], %[s1]\n\t"
            "cmovnzq %[d2], %[s2]\n\t"
            "cmovnzq %[d3], %[s3]\n\t"
            : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2), [s3] "+&r"(s3),
              [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
              [c] "=&r"(c)
            : [r] "r"(right), [m] "r"(mod)
            : "cc", "memory"
        );
        result[0] = s0; result[1] = s1; result[2] = s2; result[3] = s3;
        return;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
        uint64_t d0, d1, d2, d3, d4, d5, t, c;
        __asm__ volatile (
            "movq    0(%[l]), %[d0]\n\t"
            "subq    0(%[r]), %[d0]\n\t"
            "movq    %[d0], %%xmm0\n\t"
            "movq    8(%[l]), %[d1]\n\t"
            "sbbq    8(%[r]), %[d1]\n\t"
            "movq    %[d1], %%xmm1\n\t"
            "movq    16(%[l]), %[d2]\n\t"
            "sbbq    16(%[r]), %[d2]\n\t"
            "movq    %[d2], %%xmm2\n\t"
            "movq    24(%[l]), %[d3]\n\t"
            "sbbq    24(%[r]), %[d3]\n\t"
            "movq    %[d3], %%xmm3\n\t"
            "movq    32(%[l]), %[d4]\n\t"
            "sbbq    32(%[r]), %[d4]\n\t"
            "movq    %[d4], %%xmm4\n\t"
            "movq    40(%[l]), %[d5]\n\t"
            "sbbq    40(%[r]), %[d5]\n\t"
            "movq    %[d5], %%xmm5\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "addq    0(%[m]), %[d0]\n\t"
            "adcq    8(%[m]), %[d1]\n\t"
            "adcq    16(%[m]), %[d2]\n\t"
            "adcq    24(%[m]), %[d3]\n\t"
            "adcq    32(%[m]), %[d4]\n\t"
            "adcq    40(%[m]), %[d5]\n\t"
            "testq   %[c], %[c]\n\t"
            "movq    %%xmm0, %[t]\n\t"
            "cmovzq  %[t], %[d0]\n\t"
            "movq    %%xmm1, %[t]\n\t"
            "cmovzq  %[t], %[d1]\n\t"
            "movq    %%xmm2, %[t]\n\t"
            "cmovzq  %[t], %[d2]\n\t"
            "movq    %%xmm3, %[t]\n\t"
            "cmovzq  %[t], %[d3]\n\t"
            "movq    %%xmm4, %[t]\n\t"
            "cmovzq  %[t], %[d4]\n\t"
            "movq    %%xmm5, %[t]\n\t"
            "cmovzq  %[t], %[d5]\n\t"
            : [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2),
              [d3] "=&r"(d3), [d4] "=&r"(d4), [d5] "=&r"(d5),
              [t] "=&r"(t), [c] "=&r"(c)
            : [l] "r"(left), [r] "r"(right), [m] "r"(mod)
            : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
        );
        result[0] = d0; result[1] = d1; result[2] = d2;
        result[3] = d3; result[4] = d4; result[5] = d5;
        return;
    }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) {
        uint64_t s0 = left[0], s1 = left[1], s2 = left[2];
        uint64_t d0, d1, d2, c;
        __asm__ volatile (
            "subq    0(%[r]), %[s0]\n\t"
            "sbbq    8(%[r]), %[s1]\n\t"
            "sbbq    16(%[r]), %[s2]\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "movq    %[s0], %[d0]\n\t"
            "movq    %[s1], %[d1]\n\t"
            "movq    %[s2], %[d2]\n\t"
            "addq    0(%[m]), %[d0]\n\t"
            "adcq    8(%[m]), %[d1]\n\t"
            "adcq    16(%[m]), %[d2]\n\t"
            "testq   %[c], %[c]\n\t"
            "cmovnzq %[d0], %[s0]\n\t"
            "cmovnzq %[d1], %[s1]\n\t"
            "cmovnzq %[d2], %[s2]\n\t"
            : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2),
              [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2),
              [c] "=&r"(c)
            : [r] "r"(right), [m] "r"(mod)
            : "cc", "memory"
        );
        result[0] = s0; result[1] = s1; result[2] = s2;
        return;
    }
#endif
    {
        uECC_word_t tmp[uECC_MAX_WORDS];
        uECC_word_t borrow = uECC_vli_sub(result, left, right, num_words);
        uECC_word_t mask = (uECC_word_t)0 - borrow;
        wordcount_t i;
        uECC_vli_add(tmp, result, mod, num_words);
        uECC_BARRIER_R(mask);
        for (i = 0; i < num_words; ++i) {
            result[i] ^= (result[i] ^ tmp[i]) & mask;
        }
    }
}
#define asm_modSub 1

/* Constant-time modular halving: a = a / 2 mod p (a < p, p odd). */
uECC_X64_MULTI_NOINLINE uECC_MAYBE_UNUSED static void vli_modHalf(uECC_word_t *a,
                                          uECC_word_t *scratch,
                                          const uECC_word_t *p,
                                          wordcount_t num_words) {
    (void)scratch;
#if uECC_X64_NEED_4
    if (num_words == 4) {
        uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        uint64_t t0, t1, t2, t3, c, z;
        __asm__ volatile (
            "movq    %[a0], %[t0]\n\t"
            "movq    %[a1], %[t1]\n\t"
            "movq    %[a2], %[t2]\n\t"
            "movq    %[a3], %[t3]\n\t"
            "addq    0(%[p]), %[t0]\n\t"
            "adcq    8(%[p]), %[t1]\n\t"
            "adcq    16(%[p]), %[t2]\n\t"
            "adcq    24(%[p]), %[t3]\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "xorl    %k[z], %k[z]\n\t"
            "testq   $1, %[a0]\n\t"
            "cmovnzq %[t0], %[a0]\n\t"
            "cmovnzq %[t1], %[a1]\n\t"
            "cmovnzq %[t2], %[a2]\n\t"
            "cmovnzq %[t3], %[a3]\n\t"
            "cmovzq  %[z], %[c]\n\t"
            "shrdq   $1, %[a1], %[a0]\n\t"
            "shrdq   $1, %[a2], %[a1]\n\t"
            "shrdq   $1, %[a3], %[a2]\n\t"
            "shrdq   $1, %[c],  %[a3]\n\t"
            : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2), [a3] "+&r"(a3),
              [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
              [c] "=&r"(c), [z] "=&r"(z)
            : [p] "r"(p)
            : "cc", "memory"
        );
        a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3;
        return;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
        uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5];
        uint64_t t, c, odd;
        __asm__ volatile (
            "movq    %[a0], %%xmm0\n\t"
            "movq    %[a1], %%xmm1\n\t"
            "movq    %[a2], %%xmm2\n\t"
            "movq    %[a3], %%xmm3\n\t"
            "movq    %[a4], %%xmm4\n\t"
            "movq    %[a5], %%xmm5\n\t"
            "movq    %[a0], %[odd]\n\t"
            "addq    0(%[p]), %[a0]\n\t"
            "adcq    8(%[p]), %[a1]\n\t"
            "adcq    16(%[p]), %[a2]\n\t"
            "adcq    24(%[p]), %[a3]\n\t"
            "adcq    32(%[p]), %[a4]\n\t"
            "adcq    40(%[p]), %[a5]\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "xorl    %k[t], %k[t]\n\t"
            "testq   $1, %[odd]\n\t"
            "cmovzq  %[t], %[c]\n\t"
            "movq    %%xmm0, %[t]\n\t"
            "cmovzq  %[t], %[a0]\n\t"
            "movq    %%xmm1, %[t]\n\t"
            "cmovzq  %[t], %[a1]\n\t"
            "movq    %%xmm2, %[t]\n\t"
            "cmovzq  %[t], %[a2]\n\t"
            "movq    %%xmm3, %[t]\n\t"
            "cmovzq  %[t], %[a3]\n\t"
            "movq    %%xmm4, %[t]\n\t"
            "cmovzq  %[t], %[a4]\n\t"
            "movq    %%xmm5, %[t]\n\t"
            "cmovzq  %[t], %[a5]\n\t"
            "shrdq   $1, %[a1], %[a0]\n\t"
            "shrdq   $1, %[a2], %[a1]\n\t"
            "shrdq   $1, %[a3], %[a2]\n\t"
            "shrdq   $1, %[a4], %[a3]\n\t"
            "shrdq   $1, %[a5], %[a4]\n\t"
            "shrdq   $1, %[c],  %[a5]\n\t"
            : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2),
              [a3] "+&r"(a3), [a4] "+&r"(a4), [a5] "+&r"(a5),
              [t] "=&r"(t), [c] "=&r"(c), [odd] "=&r"(odd)
            : [p] "r"(p)
            : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
        );
        a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3; a[4] = a4; a[5] = a5;
        return;
    }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) {
        uint64_t a0 = a[0], a1 = a[1], a2 = a[2];
        uint64_t t0, t1, t2, c, z;
        __asm__ volatile (
            "movq    %[a0], %[t0]\n\t"
            "movq    %[a1], %[t1]\n\t"
            "movq    %[a2], %[t2]\n\t"
            "addq    0(%[p]), %[t0]\n\t"
            "adcq    8(%[p]), %[t1]\n\t"
            "adcq    16(%[p]), %[t2]\n\t"
            "movl    $0, %k[c]\n\t"
            "adcq    $0, %[c]\n\t"
            "xorl    %k[z], %k[z]\n\t"
            "testq   $1, %[a0]\n\t"
            "cmovnzq %[t0], %[a0]\n\t"
            "cmovnzq %[t1], %[a1]\n\t"
            "cmovnzq %[t2], %[a2]\n\t"
            "cmovzq  %[z], %[c]\n\t"
            "shrdq   $1, %[a1], %[a0]\n\t"
            "shrdq   $1, %[a2], %[a1]\n\t"
            "shrdq   $1, %[c],  %[a2]\n\t"
            : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2),
              [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
              [c] "=&r"(c), [z] "=&r"(z)
            : [p] "r"(p)
            : "cc", "memory"
        );
        a[0] = a0; a[1] = a1; a[2] = a2;
        return;
    }
#endif
    {
        uECC_word_t bit = a[0] & 1u;
        uECC_word_t mask, lo, carry, pm;
        wordcount_t i;
        uECC_BARRIER_R(bit);
        mask = (uECC_word_t)0 - bit;
        pm = p[0] & mask;
        lo = a[0] + pm;
        carry = (lo < a[0]) ? 1u : 0u;
        for (i = 1; i < num_words; ++i) {
            uECC_word_t s1 = a[i] + carry;
            uECC_word_t c1 = (s1 < a[i]) ? 1u : 0u;
            uECC_word_t w = s1 + (p[i] & mask);
            carry = c1 + ((w < s1) ? 1u : 0u);
            a[i - 1] = (lo >> 1) | (w << 63);
            lo = w;
        }
        a[num_words - 1] = (lo >> 1) | (carry << 63);
    }
}
#define asm_modHalf 1

#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API */

/* ============================================================================
   Shared 4x4 multiply & 4-word square asm building blocks (for fused curves)
   ============================================================================ */

#if uECC_X64_CAN_ADX
#define X64_MUL4_TO_REGS_ADX \
        "movq   0(%[a]), %%rdx\n\t" \
        "mulx   0(%[b]), %[t0], %[t1]\n\t" \
        "mulx   8(%[b]), %[lo], %[t2]\n\t" \
        "addq   %[lo], %[t1]\n\t" \
        "mulx   16(%[b]), %[lo], %[t3]\n\t" \
        "adcq   %[lo], %[t2]\n\t" \
        "mulx   24(%[b]), %[lo], %[t4]\n\t" \
        "adcq   %[lo], %[t3]\n\t" \
        "adcq   $0, %[t4]\n\t" \
        "movq   8(%[a]), %%rdx\n\t" \
        "xorl   %k[t5], %k[t5]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t1]\n\t" \
        "adox   %[hi], %[t2]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t2]\n\t" \
        "adox   %[hi], %[t3]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t3]\n\t" \
        "adox   %[hi], %[t4]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t4]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adox   %[hi], %[t5]\n\t" \
        "adcx   %[lo], %[t5]\n\t" \
        "movq   16(%[a]), %%rdx\n\t" \
        "xorl   %k[t6], %k[t6]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t2]\n\t" \
        "adox   %[hi], %[t3]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t3]\n\t" \
        "adox   %[hi], %[t4]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t4]\n\t" \
        "adox   %[hi], %[t5]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t5]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adox   %[hi], %[t6]\n\t" \
        "adcx   %[lo], %[t6]\n\t" \
        "movq   24(%[a]), %%rdx\n\t" \
        "xorl   %k[t7], %k[t7]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t3]\n\t" \
        "adox   %[hi], %[t4]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t4]\n\t" \
        "adox   %[hi], %[t5]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t5]\n\t" \
        "adox   %[hi], %[t6]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t6]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adox   %[hi], %[t7]\n\t" \
        "adcx   %[lo], %[t7]\n\t"

#define X64_SQR4_TO_REGS_ADX \
        "movq   0(%[a]), %%rdx\n\t" \
        "mulx   8(%[a]), %[t1], %[t2]\n\t" \
        "mulx   16(%[a]), %[lo], %[t3]\n\t" \
        "addq   %[lo], %[t2]\n\t" \
        "mulx   24(%[a]), %[lo], %[t4]\n\t" \
        "adcq   %[lo], %[t3]\n\t" \
        "adcq   $0, %[t4]\n\t" \
        "movq   8(%[a]), %%rdx\n\t" \
        "xorl   %k[t5], %k[t5]\n\t" \
        "mulx   16(%[a]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t3]\n\t" \
        "adox   %[hi], %[t4]\n\t" \
        "mulx   24(%[a]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[t4]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adox   %[hi], %[t5]\n\t" \
        "adcx   %[lo], %[t5]\n\t" \
        "movq   16(%[a]), %%rdx\n\t" \
        "mulx   24(%[a]), %[lo], %[t6]\n\t" \
        "addq   %[lo], %[t5]\n\t" \
        "adcq   $0, %[t6]\n\t" \
        "xorl   %k[t7], %k[t7]\n\t" \
        "movq   0(%[a]), %%rdx\n\t" \
        "mulx   %%rdx, %[t0], %[hi]\n\t" \
        "adcx   %[t1], %[t1]\n\t" \
        "adox   %[hi], %[t1]\n\t" \
        "movq   8(%[a]), %%rdx\n\t" \
        "mulx   %%rdx, %[lo], %[hi]\n\t" \
        "adcx   %[t2], %[t2]\n\t" \
        "adox   %[lo], %[t2]\n\t" \
        "adcx   %[t3], %[t3]\n\t" \
        "adox   %[hi], %[t3]\n\t" \
        "movq   16(%[a]), %%rdx\n\t" \
        "mulx   %%rdx, %[lo], %[hi]\n\t" \
        "adcx   %[t4], %[t4]\n\t" \
        "adox   %[lo], %[t4]\n\t" \
        "adcx   %[t5], %[t5]\n\t" \
        "adox   %[hi], %[t5]\n\t" \
        "movq   24(%[a]), %%rdx\n\t" \
        "mulx   %%rdx, %[lo], %[hi]\n\t" \
        "adcx   %[t6], %[t6]\n\t" \
        "adox   %[lo], %[t6]\n\t" \
        "adcx   %[t7], %[t7]\n\t" \
        "adox   %[hi], %[t7]\n\t"
#endif /* uECC_X64_CAN_ADX */

#if !uECC_X64_STATIC_ADX
/* Baseline 4x4 product: stores limb 0 in %%xmm0 (zero stack spills!) and limbs 1..7 in t1..t7. */
#define X64_MUL4_TO_XMM0_REGS_BASE \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "movq   %%rax, %%xmm0\n\t" \
        "movq   %%rdx, %[t1]\n\t" \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "xorl   %k[t2], %k[t2]\n\t" \
        "addq   %%rax, %[t1]\n\t" \
        "adcq   %%rdx, %[t2]\n\t" \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "xorl   %k[t3], %k[t3]\n\t" \
        "addq   %%rax, %[t2]\n\t" \
        "adcq   %%rdx, %[t3]\n\t" \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "xorl   %k[t4], %k[t4]\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "adcq   %%rdx, %[t4]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "addq   %%rax, %[t1]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "xorl   %k[c1], %k[c1]\n\t" \
        "addq   %[c0], %[t2]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "addq   %%rax, %[t2]\n\t" \
        "adcq   %%rdx, %[c1]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "xorl   %k[c0], %k[c0]\n\t" \
        "addq   %[c1], %[t3]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "xorl   %k[t5], %k[t5]\n\t" \
        "addq   %[c0], %[t4]\n\t" \
        "adcq   $0, %[t5]\n\t" \
        "addq   %%rax, %[t4]\n\t" \
        "adcq   %%rdx, %[t5]\n\t" \
        "movq   16(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "addq   %%rax, %[t2]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   16(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "xorl   %k[c1], %k[c1]\n\t" \
        "addq   %[c0], %[t3]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "adcq   %%rdx, %[c1]\n\t" \
        "movq   16(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "xorl   %k[c0], %k[c0]\n\t" \
        "addq   %[c1], %[t4]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[t4]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   16(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "xorl   %k[t6], %k[t6]\n\t" \
        "addq   %[c0], %[t5]\n\t" \
        "adcq   $0, %[t6]\n\t" \
        "addq   %%rax, %[t5]\n\t" \
        "adcq   %%rdx, %[t6]\n\t" \
        "movq   24(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   24(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "xorl   %k[c1], %k[c1]\n\t" \
        "addq   %[c0], %[t4]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "addq   %%rax, %[t4]\n\t" \
        "adcq   %%rdx, %[c1]\n\t" \
        "movq   24(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "xorl   %k[c0], %k[c0]\n\t" \
        "addq   %[c1], %[t5]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[t5]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   24(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "xorl   %k[t7], %k[t7]\n\t" \
        "addq   %[c0], %[t6]\n\t" \
        "adcq   $0, %[t7]\n\t" \
        "addq   %%rax, %[t6]\n\t" \
        "adcq   %%rdx, %[t7]\n\t"

#define X64_SQR4_TO_REGS_BASE \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   8(%[a])\n\t" \
        "movq   %%rax, %[t1]\n\t" \
        "movq   %%rdx, %[t2]\n\t" \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   16(%[a])\n\t" \
        "xorl   %k[t3], %k[t3]\n\t" \
        "addq   %%rax, %[t2]\n\t" \
        "adcq   %%rdx, %[t3]\n\t" \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   24(%[a])\n\t" \
        "xorl   %k[t4], %k[t4]\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "adcq   %%rdx, %[t4]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   16(%[a])\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   24(%[a])\n\t" \
        "xorl   %k[t5], %k[t5]\n\t" \
        "addq   %[c0], %[t4]\n\t" \
        "adcq   $0, %[t5]\n\t" \
        "addq   %%rax, %[t4]\n\t" \
        "adcq   %%rdx, %[t5]\n\t" \
        "movq   16(%[a]), %%rax\n\t" \
        "mulq   24(%[a])\n\t" \
        "xorl   %k[t6], %k[t6]\n\t" \
        "addq   %%rax, %[t5]\n\t" \
        "adcq   %%rdx, %[t6]\n\t" \
        "xorl   %k[t7], %k[t7]\n\t" \
        "addq   %[t1], %[t1]\n\t" \
        "adcq   %[t2], %[t2]\n\t" \
        "adcq   %[t3], %[t3]\n\t" \
        "adcq   %[t4], %[t4]\n\t" \
        "adcq   %[t5], %[t5]\n\t" \
        "adcq   %[t6], %[t6]\n\t" \
        "adcq   $0, %[t7]\n\t" \
        "movq   0(%[a]), %%rax\n\t" \
        "mulq   %%rax\n\t" \
        "movq   %%rax, %[t0]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "movq   8(%[a]), %%rax\n\t" \
        "mulq   %%rax\n\t" \
        "addq   %[c0], %[t1]\n\t" \
        "adcq   %%rax, %[t2]\n\t" \
        "adcq   %%rdx, %[t3]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   16(%[a]), %%rax\n\t" \
        "mulq   %%rax\n\t" \
        "addq   %[c0], %%rax\n\t" \
        "adcq   $0, %%rdx\n\t" \
        "addq   %%rax, %[t4]\n\t" \
        "adcq   %%rdx, %[t5]\n\t" \
        "movl   $0, %k[c1]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "movq   24(%[a]), %%rax\n\t" \
        "mulq   %%rax\n\t" \
        "addq   %[c1], %%rax\n\t" \
        "adcq   $0, %%rdx\n\t" \
        "addq   %%rax, %[t6]\n\t" \
        "adcq   %%rdx, %[t7]\n\t"
#endif /* !uECC_X64_STATIC_ADX */

/* ============================================================================
   Multiplication: uECC_vli_mult (3x3, 4x4, 6x6 ADX + baseline with dispatch)
   ============================================================================ */

#if uECC_X64_NEED_4
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mult_4_adx(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t w0, w1, w2, w3, lo, hi;
#define X64_M4_ADX_ROW(OFF, U0, U1, U2, U3) \
        "movq   " #OFF "(%[a]), %%rdx\n\t" \
        "xorl   %k[lo], %k[lo]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "movq   %[" #U0 "], " #OFF "(%[r])\n\t" \
        "movl   $0, %k[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adox   %[hi], %[" #U0 "]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t"
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   0(%[b]), %[lo], %[w0]\n\t"
        "movq   %[lo], 0(%[r])\n\t"
        "mulx   8(%[b]), %[lo], %[w1]\n\t"
        "addq   %[lo], %[w0]\n\t"
        "mulx   16(%[b]), %[lo], %[w2]\n\t"
        "adcq   %[lo], %[w1]\n\t"
        "mulx   24(%[b]), %[lo], %[w3]\n\t"
        "adcq   %[lo], %[w2]\n\t"
        "adcq   $0, %[w3]\n\t"
        X64_M4_ADX_ROW(8,  w0, w1, w2, w3)
        X64_M4_ADX_ROW(16, w1, w2, w3, w0)
        X64_M4_ADX_ROW(24, w2, w3, w0, w1)
        "movq   %[w3], 32(%[r])\n\t"
        "movq   %[w0], 40(%[r])\n\t"
        "movq   %[w1], 48(%[r])\n\t"
        "movq   %[w2], 56(%[r])\n\t"
        : [w0] "=&r"(w0), [w1] "=&r"(w1), [w2] "=&r"(w2), [w3] "=&r"(w3),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [r] "r"(r), [a] "r"(a), [b] "r"(b)
        : "rdx", "cc", "memory"
    );
#undef X64_M4_ADX_ROW
}
#endif
#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_mult_4_base(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t w0, w1, w2, w3, c0, c1;
#define X64_M4_BASE_ROW(OFF, U0, U1, U2, U3) \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "addq   %%rax, %[" #U0 "]\n\t" \
        "movq   %[" #U0 "], " #OFF "(%[r])\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "xorl   %k[c1], %k[c1]\n\t" \
        "addq   %[c0], %[" #U1 "]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %%rdx, %[c1]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "xorl   %k[c0], %k[c0]\n\t" \
        "addq   %[c1], %[" #U2 "]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U2 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "xorl   %k[" #U0 "], %k[" #U0 "]\n\t" \
        "addq   %[c0], %[" #U3 "]\n\t" \
        "adcq   $0, %[" #U0 "]\n\t" \
        "addq   %%rax, %[" #U3 "]\n\t" \
        "adcq   %%rdx, %[" #U0 "]\n\t"
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "movq   %%rax, 0(%[r])\n\t"
        "movq   %%rdx, %[w0]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "xorl   %k[w1], %k[w1]\n\t"
        "addq   %%rax, %[w0]\n\t"
        "adcq   %%rdx, %[w1]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "xorl   %k[w2], %k[w2]\n\t"
        "addq   %%rax, %[w1]\n\t"
        "adcq   %%rdx, %[w2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "xorl   %k[w3], %k[w3]\n\t"
        "addq   %%rax, %[w2]\n\t"
        "adcq   %%rdx, %[w3]\n\t"
        X64_M4_BASE_ROW(8,  w0, w1, w2, w3)
        X64_M4_BASE_ROW(16, w1, w2, w3, w0)
        X64_M4_BASE_ROW(24, w2, w3, w0, w1)
        "movq   %[w3], 32(%[r])\n\t"
        "movq   %[w0], 40(%[r])\n\t"
        "movq   %[w1], 48(%[r])\n\t"
        "movq   %[w2], 56(%[r])\n\t"
        : [w0] "=&r"(w0), [w1] "=&r"(w1), [w2] "=&r"(w2), [w3] "=&r"(w3),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [r] "r"(r), [a] "r"(a), [b] "r"(b)
        : "rax", "rdx", "cc", "memory"
    );
#undef X64_M4_BASE_ROW
}
#endif
uECC_MAYBE_UNUSED
static void x64_mult_4(uint64_t *r, const uint64_t *a, const uint64_t *b) {
#if uECC_X64_STATIC_ADX
    x64_mult_4_adx(r, a, b);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_mult_4_adx(r, a, b); } else { x64_mult_4_base(r, a, b); }
#else
    x64_mult_4_base(r, a, b);
#endif
}
#endif /* uECC_X64_NEED_4 */

#if uECC_X64_NEED_6
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mult_6_adx(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t w0, w1, w2, w3, w4, w5, lo, hi;
#define X64_M6_ADX_ROW(OFF, U0, U1, U2, U3, U4, U5) \
        "movq   " #OFF "(%[a]), %%rdx\n\t" \
        "xorl   %k[lo], %k[lo]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "movq   %[" #U0 "], " #OFF "(%[r])\n\t" \
        "movl   $0, %k[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "mulx   32(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U4 "]\n\t" \
        "adox   %[hi], %[" #U5 "]\n\t" \
        "mulx   40(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U5 "]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adox   %[hi], %[" #U0 "]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t"
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   0(%[b]), %[lo], %[w0]\n\t"
        "movq   %[lo], 0(%[r])\n\t"
        "mulx   8(%[b]), %[lo], %[w1]\n\t"
        "addq   %[lo], %[w0]\n\t"
        "mulx   16(%[b]), %[lo], %[w2]\n\t"
        "adcq   %[lo], %[w1]\n\t"
        "mulx   24(%[b]), %[lo], %[w3]\n\t"
        "adcq   %[lo], %[w2]\n\t"
        "mulx   32(%[b]), %[lo], %[w4]\n\t"
        "adcq   %[lo], %[w3]\n\t"
        "mulx   40(%[b]), %[lo], %[w5]\n\t"
        "adcq   %[lo], %[w4]\n\t"
        "adcq   $0, %[w5]\n\t"
        X64_M6_ADX_ROW(8,  w0, w1, w2, w3, w4, w5)
        X64_M6_ADX_ROW(16, w1, w2, w3, w4, w5, w0)
        X64_M6_ADX_ROW(24, w2, w3, w4, w5, w0, w1)
        X64_M6_ADX_ROW(32, w3, w4, w5, w0, w1, w2)
        X64_M6_ADX_ROW(40, w4, w5, w0, w1, w2, w3)
        "movq   %[w5], 48(%[r])\n\t"
        "movq   %[w0], 56(%[r])\n\t"
        "movq   %[w1], 64(%[r])\n\t"
        "movq   %[w2], 72(%[r])\n\t"
        "movq   %[w3], 80(%[r])\n\t"
        "movq   %[w4], 88(%[r])\n\t"
        : [w0] "=&r"(w0), [w1] "=&r"(w1), [w2] "=&r"(w2),
          [w3] "=&r"(w3), [w4] "=&r"(w4), [w5] "=&r"(w5),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [r] "r"(r), [a] "r"(a), [b] "r"(b)
        : "rdx", "cc", "memory"
    );
#undef X64_M6_ADX_ROW
}
#endif
#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_mult_6_base(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t w0, w1, w2, w3, w4, w5, c0, c1;
#define X64_M6_BASE_ROW(OFF, U0, U1, U2, U3, U4, U5) \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "addq   %%rax, %[" #U0 "]\n\t" \
        "movq   %[" #U0 "], " #OFF "(%[r])\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "xorl   %k[c1], %k[c1]\n\t" \
        "addq   %[c0], %[" #U1 "]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %%rdx, %[c1]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "xorl   %k[c0], %k[c0]\n\t" \
        "addq   %[c1], %[" #U2 "]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U2 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "xorl   %k[c1], %k[c1]\n\t" \
        "addq   %[c0], %[" #U3 "]\n\t" \
        "adcq   $0, %[c1]\n\t" \
        "addq   %%rax, %[" #U3 "]\n\t" \
        "adcq   %%rdx, %[c1]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   32(%[b])\n\t" \
        "xorl   %k[c0], %k[c0]\n\t" \
        "addq   %[c1], %[" #U4 "]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U4 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   40(%[b])\n\t" \
        "xorl   %k[" #U0 "], %k[" #U0 "]\n\t" \
        "addq   %[c0], %[" #U5 "]\n\t" \
        "adcq   $0, %[" #U0 "]\n\t" \
        "addq   %%rax, %[" #U5 "]\n\t" \
        "adcq   %%rdx, %[" #U0 "]\n\t"
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "movq   %%rax, 0(%[r])\n\t"
        "movq   %%rdx, %[w0]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "xorl   %k[w1], %k[w1]\n\t"
        "addq   %%rax, %[w0]\n\t"
        "adcq   %%rdx, %[w1]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "xorl   %k[w2], %k[w2]\n\t"
        "addq   %%rax, %[w1]\n\t"
        "adcq   %%rdx, %[w2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "xorl   %k[w3], %k[w3]\n\t"
        "addq   %%rax, %[w2]\n\t"
        "adcq   %%rdx, %[w3]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   32(%[b])\n\t"
        "xorl   %k[w4], %k[w4]\n\t"
        "addq   %%rax, %[w3]\n\t"
        "adcq   %%rdx, %[w4]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   40(%[b])\n\t"
        "xorl   %k[w5], %k[w5]\n\t"
        "addq   %%rax, %[w4]\n\t"
        "adcq   %%rdx, %[w5]\n\t"
        X64_M6_BASE_ROW(8,  w0, w1, w2, w3, w4, w5)
        X64_M6_BASE_ROW(16, w1, w2, w3, w4, w5, w0)
        X64_M6_BASE_ROW(24, w2, w3, w4, w5, w0, w1)
        X64_M6_BASE_ROW(32, w3, w4, w5, w0, w1, w2)
        X64_M6_BASE_ROW(40, w4, w5, w0, w1, w2, w3)
        "movq   %[w5], 48(%[r])\n\t"
        "movq   %[w0], 56(%[r])\n\t"
        "movq   %[w1], 64(%[r])\n\t"
        "movq   %[w2], 72(%[r])\n\t"
        "movq   %[w3], 80(%[r])\n\t"
        "movq   %[w4], 88(%[r])\n\t"
        : [w0] "=&r"(w0), [w1] "=&r"(w1), [w2] "=&r"(w2),
          [w3] "=&r"(w3), [w4] "=&r"(w4), [w5] "=&r"(w5),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [r] "r"(r), [a] "r"(a), [b] "r"(b)
        : "rax", "rdx", "cc", "memory"
    );
#undef X64_M6_BASE_ROW
}
#endif
uECC_MAYBE_UNUSED
static void x64_mult_6(uint64_t *r, const uint64_t *a, const uint64_t *b) {
#if uECC_X64_STATIC_ADX
    x64_mult_6_adx(r, a, b);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_mult_6_adx(r, a, b); } else { x64_mult_6_base(r, a, b); }
#else
    x64_mult_6_base(r, a, b);
#endif
}
#endif /* uECC_X64_NEED_6 */

#if uECC_X64_NEED_3
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mult_3_adx(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t t0, t1, t2, t3, t4, t5, lo, hi;
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   0(%[b]), %[t0], %[t1]\n\t"
        "mulx   8(%[b]), %[lo], %[t2]\n\t"
        "addq   %[lo], %[t1]\n\t"
        "mulx   16(%[b]), %[lo], %[t3]\n\t"
        "adcq   %[lo], %[t2]\n\t"
        "adcq   $0, %[t3]\n\t"
        "movq   8(%[a]), %%rdx\n\t"
        "xorl   %k[t4], %k[t4]\n\t"
        "mulx   0(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t1]\n\t"
        "adox   %[hi], %[t2]\n\t"
        "mulx   8(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t2]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "mulx   16(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[t4]\n\t"
        "adcx   %[lo], %[t4]\n\t"
        "movq   16(%[a]), %%rdx\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        "mulx   0(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t2]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "mulx   8(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "adox   %[hi], %[t4]\n\t"
        "mulx   16(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t4]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[t5]\n\t"
        "adcx   %[lo], %[t5]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(a), [b] "r"(b)
        : "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3; r[4] = t4; r[5] = t5;
}
#endif
#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_mult_3_base(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t t0, t1, t2, t3, t4, t5, c0, c1;
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "movq   %%rax, %[t0]\n\t"
        "movq   %%rdx, %[t1]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "xorl   %k[t2], %k[t2]\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   %%rdx, %[t2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "xorl   %k[t3], %k[t3]\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   %%rdx, %[t3]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "addq   %%rax, %[t1]\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "xorl   %k[c1], %k[c1]\n\t"
        "addq   %[c0], %[t2]\n\t"
        "adcq   $0, %[c1]\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   %%rdx, %[c1]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "xorl   %k[t4], %k[t4]\n\t"
        "addq   %[c1], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   %%rdx, %[t4]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "addq   %%rax, %[t2]\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "xorl   %k[c1], %k[c1]\n\t"
        "addq   %[c0], %[t3]\n\t"
        "adcq   $0, %[c1]\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   %%rdx, %[c1]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        "addq   %[c1], %[t4]\n\t"
        "adcq   $0, %[t5]\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   %%rdx, %[t5]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(a), [b] "r"(b)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3; r[4] = t4; r[5] = t5;
}
#endif
uECC_MAYBE_UNUSED
static void x64_mult_3(uint64_t *r, const uint64_t *a, const uint64_t *b) {
#if uECC_X64_STATIC_ADX
    x64_mult_3_adx(r, a, b);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_mult_3_adx(r, a, b); } else { x64_mult_3_base(r, a, b); }
#else
    x64_mult_3_base(r, a, b);
#endif
}
#endif /* uECC_X64_NEED_3 */

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                                      const uECC_word_t *left,
                                                      const uECC_word_t *right,
                                                      wordcount_t num_words) {
#if uECC_X64_NEED_4
    if (num_words == 4) { x64_mult_4(result, left, right); return; }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) { x64_mult_6(result, left, right); return; }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) { x64_mult_3(result, left, right); return; }
#endif
    {
        int i, j;
#if uECC_ENABLE_VLI_API
        if (num_words <= 0) { return; }
#endif
        for (i = 0; i < num_words * 2; ++i) { result[i] = 0; }
        for (i = 0; i < num_words; ++i) {
            uint64_t carry = 0;
            uint64_t ai = left[i];
            for (j = 0; j < num_words; ++j) {
                uint64_t lo, hi;
                __asm__ volatile (
                    "mulq %[bj]\n\t"
                    : "=a"(lo), "=d"(hi)
                    : "a"(ai), [bj] "rm"(right[j])
                    : "cc"
                );
                {
                    uint64_t s1 = result[i + j] + lo;
                    uint64_t c1 = (s1 < lo);
                    uint64_t s2 = s1 + carry;
                    uint64_t c2 = (s2 < carry);
                    result[i + j] = s2;
                    carry = hi + c1 + c2;
                }
            }
            result[i + num_words] = carry;
        }
    }
}
#define asm_mult 1

/* ============================================================================
   Squaring: uECC_vli_square (3, 4, 6-word ADX + baseline with dispatch)
   ============================================================================ */

#if uECC_SQUARE_FUNC

#if uECC_X64_NEED_4
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_square_4_adx(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        X64_SQR4_TO_REGS_ADX
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(a)
        : "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3;
    r[4] = t4; r[5] = t5; r[6] = t6; r[7] = t7;
}
#endif
#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_square_4_base(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        X64_SQR4_TO_REGS_BASE
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(a)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3;
    r[4] = t4; r[5] = t5; r[6] = t6; r[7] = t7;
}
#endif
uECC_MAYBE_UNUSED
static void x64_square_4(uint64_t *r, const uint64_t *a) {
#if uECC_X64_STATIC_ADX
    x64_square_4_adx(r, a);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_square_4_adx(r, a); } else { x64_square_4_base(r, a); }
#else
    x64_square_4_base(r, a);
#endif
}
#endif /* uECC_X64_NEED_4 */

#if uECC_X64_NEED_6
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_square_6_adx(uint64_t *r, const uint64_t *a) {
    uint64_t w0, w1, w2, w3, w4, lo, hi;
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   8(%[a]), %[lo], %[w0]\n\t"
        "movq   %[lo], 8(%[r])\n\t"
        "mulx   16(%[a]), %[lo], %[w1]\n\t"
        "addq   %[lo], %[w0]\n\t"
        "movq   %[w0], 16(%[r])\n\t"
        "mulx   24(%[a]), %[lo], %[w2]\n\t"
        "adcq   %[lo], %[w1]\n\t"
        "mulx   32(%[a]), %[lo], %[w3]\n\t"
        "adcq   %[lo], %[w2]\n\t"
        "mulx   40(%[a]), %[lo], %[w4]\n\t"
        "adcq   %[lo], %[w3]\n\t"
        "adcq   $0, %[w4]\n\t"
        "movq   8(%[a]), %%rdx\n\t"
        "xorl   %k[w0], %k[w0]\n\t"
        "mulx   16(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w1]\n\t"
        "movq   %[w1], 24(%[r])\n\t"
        "adox   %[hi], %[w2]\n\t"
        "mulx   24(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w2]\n\t"
        "movq   %[w2], 32(%[r])\n\t"
        "adox   %[hi], %[w3]\n\t"
        "mulx   32(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w3]\n\t"
        "adox   %[hi], %[w4]\n\t"
        "mulx   40(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w4]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[w0]\n\t"
        "adcx   %[lo], %[w0]\n\t"
        "movq   16(%[a]), %%rdx\n\t"
        "xorl   %k[w1], %k[w1]\n\t"
        "mulx   24(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w3]\n\t"
        "movq   %[w3], 40(%[r])\n\t"
        "adox   %[hi], %[w4]\n\t"
        "mulx   32(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w4]\n\t"
        "movq   %[w4], 48(%[r])\n\t"
        "adox   %[hi], %[w0]\n\t"
        "mulx   40(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w0]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[w1]\n\t"
        "adcx   %[lo], %[w1]\n\t"
        "movq   24(%[a]), %%rdx\n\t"
        "xorl   %k[w2], %k[w2]\n\t"
        "mulx   32(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w0]\n\t"
        "movq   %[w0], 56(%[r])\n\t"
        "adox   %[hi], %[w1]\n\t"
        "mulx   40(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[w1]\n\t"
        "movq   %[w1], 64(%[r])\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[w2]\n\t"
        "adcx   %[lo], %[w2]\n\t"
        "movq   32(%[a]), %%rdx\n\t"
        "mulx   40(%[a]), %[lo], %[w3]\n\t"
        "addq   %[lo], %[w2]\n\t"
        "adcq   $0, %[w3]\n\t"
        "xorl   %k[w4], %k[w4]\n\t"
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "movq   %[lo], 0(%[r])\n\t"
        "movq   8(%[r]), %[w0]\n\t"
        "adcx   %[w0], %[w0]\n\t"
        "adox   %[hi], %[w0]\n\t"
        "movq   %[w0], 8(%[r])\n\t"
        "movq   8(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "movq   16(%[r]), %[w0]\n\t"
        "movq   24(%[r]), %[w1]\n\t"
        "adcx   %[w0], %[w0]\n\t"
        "adox   %[lo], %[w0]\n\t"
        "movq   %[w0], 16(%[r])\n\t"
        "adcx   %[w1], %[w1]\n\t"
        "adox   %[hi], %[w1]\n\t"
        "movq   %[w1], 24(%[r])\n\t"
        "movq   16(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "movq   32(%[r]), %[w0]\n\t"
        "movq   40(%[r]), %[w1]\n\t"
        "adcx   %[w0], %[w0]\n\t"
        "adox   %[lo], %[w0]\n\t"
        "movq   %[w0], 32(%[r])\n\t"
        "adcx   %[w1], %[w1]\n\t"
        "adox   %[hi], %[w1]\n\t"
        "movq   %[w1], 40(%[r])\n\t"
        "movq   24(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "movq   48(%[r]), %[w0]\n\t"
        "movq   56(%[r]), %[w1]\n\t"
        "adcx   %[w0], %[w0]\n\t"
        "adox   %[lo], %[w0]\n\t"
        "movq   %[w0], 48(%[r])\n\t"
        "adcx   %[w1], %[w1]\n\t"
        "adox   %[hi], %[w1]\n\t"
        "movq   %[w1], 56(%[r])\n\t"
        "movq   32(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "movq   64(%[r]), %[w0]\n\t"
        "adcx   %[w0], %[w0]\n\t"
        "adox   %[lo], %[w0]\n\t"
        "movq   %[w0], 64(%[r])\n\t"
        "adcx   %[w2], %[w2]\n\t"
        "adox   %[hi], %[w2]\n\t"
        "movq   %[w2], 72(%[r])\n\t"
        "movq   40(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "adcx   %[w3], %[w3]\n\t"
        "adox   %[lo], %[w3]\n\t"
        "movq   %[w3], 80(%[r])\n\t"
        "adcx   %[w4], %[w4]\n\t"
        "adox   %[hi], %[w4]\n\t"
        "movq   %[w4], 88(%[r])\n\t"
        : [w0] "=&r"(w0), [w1] "=&r"(w1), [w2] "=&r"(w2),
          [w3] "=&r"(w3), [w4] "=&r"(w4),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [r] "r"(r), [a] "r"(a)
        : "rdx", "cc", "memory"
    );
}
#endif
#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_square_6_base(uint64_t *r, const uint64_t *a) {
    uint64_t w0, w1, w2, w3, w4, c0, c1;
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[a])\n\t"
        "movq   %%rax, 8(%[r])\n\t"
        "movq   %%rdx, %[w0]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[a])\n\t"
        "xorl   %k[w1], %k[w1]\n\t"
        "addq   %%rax, %[w0]\n\t"
        "movq   %[w0], 16(%[r])\n\t"
        "adcq   %%rdx, %[w1]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   24(%[a])\n\t"
        "xorl   %k[w2], %k[w2]\n\t"
        "addq   %%rax, %[w1]\n\t"
        "adcq   %%rdx, %[w2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   32(%[a])\n\t"
        "xorl   %k[w3], %k[w3]\n\t"
        "addq   %%rax, %[w2]\n\t"
        "adcq   %%rdx, %[w3]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   40(%[a])\n\t"
        "xorl   %k[w4], %k[w4]\n\t"
        "addq   %%rax, %[w3]\n\t"
        "adcq   %%rdx, %[w4]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   16(%[a])\n\t"
        "addq   %%rax, %[w1]\n\t"
        "movq   %[w1], 24(%[r])\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   24(%[a])\n\t"
        "xorl   %k[c1], %k[c1]\n\t"
        "addq   %[c0], %[w2]\n\t"
        "adcq   $0, %[c1]\n\t"
        "addq   %%rax, %[w2]\n\t"
        "movq   %[w2], 32(%[r])\n\t"
        "adcq   %%rdx, %[c1]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   32(%[a])\n\t"
        "xorl   %k[c0], %k[c0]\n\t"
        "addq   %[c1], %[w3]\n\t"
        "adcq   $0, %[c0]\n\t"
        "addq   %%rax, %[w3]\n\t"
        "adcq   %%rdx, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   40(%[a])\n\t"
        "xorl   %k[w0], %k[w0]\n\t"
        "addq   %[c0], %[w4]\n\t"
        "adcq   $0, %[w0]\n\t"
        "addq   %%rax, %[w4]\n\t"
        "adcq   %%rdx, %[w0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   24(%[a])\n\t"
        "addq   %%rax, %[w3]\n\t"
        "movq   %[w3], 40(%[r])\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   32(%[a])\n\t"
        "xorl   %k[c1], %k[c1]\n\t"
        "addq   %[c0], %[w4]\n\t"
        "adcq   $0, %[c1]\n\t"
        "addq   %%rax, %[w4]\n\t"
        "movq   %[w4], 48(%[r])\n\t"
        "adcq   %%rdx, %[c1]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   40(%[a])\n\t"
        "xorl   %k[w1], %k[w1]\n\t"
        "addq   %[c1], %[w0]\n\t"
        "adcq   $0, %[w1]\n\t"
        "addq   %%rax, %[w0]\n\t"
        "adcq   %%rdx, %[w1]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   32(%[a])\n\t"
        "addq   %%rax, %[w0]\n\t"
        "movq   %[w0], 56(%[r])\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   40(%[a])\n\t"
        "xorl   %k[w2], %k[w2]\n\t"
        "addq   %[c0], %[w1]\n\t"
        "adcq   $0, %[w2]\n\t"
        "addq   %%rax, %[w1]\n\t"
        "movq   %[w1], 64(%[r])\n\t"
        "adcq   %%rdx, %[w2]\n\t"
        "movq   32(%[a]), %%rax\n\t"
        "mulq   40(%[a])\n\t"
        "xorl   %k[w3], %k[w3]\n\t"
        "addq   %%rax, %[w2]\n\t"
        "adcq   %%rdx, %[w3]\n\t"
        "movq   8(%[r]), %[w0]\n\t"
        "addq   %[w0], %[w0]\n\t"
        "movq   %[w0], 8(%[r])\n\t"
        "movq   16(%[r]), %[w1]\n\t"
        "adcq   %[w1], %[w1]\n\t"
        "movq   %[w1], 16(%[r])\n\t"
        "movq   24(%[r]), %[w0]\n\t"
        "adcq   %[w0], %[w0]\n\t"
        "movq   %[w0], 24(%[r])\n\t"
        "movq   32(%[r]), %[w1]\n\t"
        "adcq   %[w1], %[w1]\n\t"
        "movq   %[w1], 32(%[r])\n\t"
        "movq   40(%[r]), %[w0]\n\t"
        "adcq   %[w0], %[w0]\n\t"
        "movq   %[w0], 40(%[r])\n\t"
        "movq   48(%[r]), %[w1]\n\t"
        "adcq   %[w1], %[w1]\n\t"
        "movq   %[w1], 48(%[r])\n\t"
        "movq   56(%[r]), %[w0]\n\t"
        "adcq   %[w0], %[w0]\n\t"
        "movq   %[w0], 56(%[r])\n\t"
        "movq   64(%[r]), %[w1]\n\t"
        "adcq   %[w1], %[w1]\n\t"
        "movq   %[w1], 64(%[r])\n\t"
        "adcq   %[w2], %[w2]\n\t"
        "adcq   %[w3], %[w3]\n\t"
        "movl   $0, %k[w4]\n\t"
        "adcq   $0, %[w4]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "movq   %%rax, 0(%[r])\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], 8(%[r])\n\t"
        "adcq   %%rax, 16(%[r])\n\t"
        "adcq   %%rdx, 24(%[r])\n\t"
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, 32(%[r])\n\t"
        "adcq   %%rdx, 40(%[r])\n\t"
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, 48(%[r])\n\t"
        "adcq   %%rdx, 56(%[r])\n\t"
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   32(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, 64(%[r])\n\t"
        "adcq   %%rdx, %[w2]\n\t"
        "movq   %[w2], 72(%[r])\n\t"
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   40(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[w3]\n\t"
        "adcq   %%rdx, %[w4]\n\t"
        "movq   %[w3], 80(%[r])\n\t"
        "movq   %[w4], 88(%[r])\n\t"
        : [w0] "=&r"(w0), [w1] "=&r"(w1), [w2] "=&r"(w2),
          [w3] "=&r"(w3), [w4] "=&r"(w4),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [r] "r"(r), [a] "r"(a)
        : "rax", "rdx", "cc", "memory"
    );
}
#endif
uECC_MAYBE_UNUSED
static void x64_square_6(uint64_t *r, const uint64_t *a) {
#if uECC_X64_STATIC_ADX
    x64_square_6_adx(r, a);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_square_6_adx(r, a); } else { x64_square_6_base(r, a); }
#else
    x64_square_6_base(r, a);
#endif
}
#endif /* uECC_X64_NEED_6 */

#if uECC_X64_NEED_3
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_square_3_adx(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, lo, hi;
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   8(%[a]), %[t1], %[t2]\n\t"
        "mulx   16(%[a]), %[lo], %[t3]\n\t"
        "addq   %[lo], %[t2]\n\t"
        "adcq   $0, %[t3]\n\t"
        "movq   8(%[a]), %%rdx\n\t"
        "mulx   16(%[a]), %[lo], %[t4]\n\t"
        "addq   %[lo], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[t0], %[hi]\n\t"
        "adcx   %[t1], %[t1]\n\t"
        "adox   %[hi], %[t1]\n\t"
        "movq   8(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "adcx   %[t2], %[t2]\n\t"
        "adox   %[lo], %[t2]\n\t"
        "adcx   %[t3], %[t3]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "movq   16(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "adcx   %[t4], %[t4]\n\t"
        "adox   %[lo], %[t4]\n\t"
        "adcx   %[t5], %[t5]\n\t"
        "adox   %[hi], %[t5]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(a)
        : "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3; r[4] = t4; r[5] = t5;
}
#endif
#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_square_3_base(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, c0;
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[a])\n\t"
        "movq   %%rax, %[t1]\n\t"
        "movq   %%rdx, %[t2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[a])\n\t"
        "xorl   %k[t3], %k[t3]\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   %%rdx, %[t3]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   16(%[a])\n\t"
        "xorl   %k[t4], %k[t4]\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   %%rdx, %[t4]\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        "addq   %[t1], %[t1]\n\t"
        "adcq   %[t2], %[t2]\n\t"
        "adcq   %[t3], %[t3]\n\t"
        "adcq   %[t4], %[t4]\n\t"
        "adcq   $0, %[t5]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "movq   %%rax, %[t0]\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %[t1]\n\t"
        "adcq   %%rax, %[t2]\n\t"
        "adcq   %%rdx, %[t3]\n\t"
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   %%rdx, %[t5]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [c0] "=&r"(c0)
        : [a] "r"(a)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3; r[4] = t4; r[5] = t5;
}
#endif
uECC_MAYBE_UNUSED
static void x64_square_3(uint64_t *r, const uint64_t *a) {
#if uECC_X64_STATIC_ADX
    x64_square_3_adx(r, a);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_square_3_adx(r, a); } else { x64_square_3_base(r, a); }
#else
    x64_square_3_base(r, a);
#endif
}
#endif /* uECC_X64_NEED_3 */

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        wordcount_t num_words) {
#if uECC_X64_NEED_4
    if (num_words == 4) { x64_square_4(result, left); return; }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) { x64_square_6(result, left); return; }
#endif
#if uECC_X64_NEED_3
    if (num_words == 3) { x64_square_3(result, left); return; }
#endif
    uECC_vli_mult(result, left, left, num_words);
}
#define asm_square 1

#endif /* uECC_SQUARE_FUNC */

/* ============================================================================
   Montgomery multiplication & reduction: Brainpool P256r1 (4w) & P384r1 (6w CIOS)
   ============================================================================ */

#if uECC_USE_MONT_REDC

#if uECC_X64_NEED_4
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mont_redc_4_adx(uint64_t *result,
                                const uint64_t *product,
                                const uint64_t *mod,
                                uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, top, lo, hi;
#define X64_MR4_ADX_STEP(OFF, U0, U1, U2, U3) \
        "movq   %[" #U0 "], %%rdx\n\t" \
        "imulq  %[m0inv], %%rdx\n\t" \
        "xorl   %k[lo], %k[lo]\n\t" \
        "mulx   0(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[" #U0 "], %[hi]\n\t" \
        "adcx   %[" #U0 "], %[hi]\n\t" \
        "movq   " #OFF "(%[p]), %[" #U0 "]\n\t" \
        "addq   %[top], %[" #U0 "]\n\t" \
        "movl   $0, %k[top]\n\t" \
        "adcq   $0, %[top]\n\t" \
        "addq   %[hi], %[" #U0 "]\n\t" \
        "adcq   $0, %[top]\n\t"
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "xorl   %k[top], %k[top]\n\t"
        X64_MR4_ADX_STEP(32, t0, t1, t2, t3)
        X64_MR4_ADX_STEP(40, t1, t2, t3, t0)
        X64_MR4_ADX_STEP(48, t2, t3, t0, t1)
        X64_MR4_ADX_STEP(56, t3, t0, t1, t2)
        "movq    %[t0], %[lo]\n\t"
        "movq    %[t1], %[hi]\n\t"
        "movq    %[t2], %%rdx\n\t"
        "subq    0(%[m]), %[lo]\n\t"
        "sbbq    8(%[m]), %[hi]\n\t"
        "sbbq    16(%[m]), %%rdx\n\t"
        "movq    %[t3], %[p]\n\t"
        "sbbq    24(%[m]), %[p]\n\t"
        "sbbq    $0, %[top]\n\t"
        "cmovncq %[lo], %[t0]\n\t"
        "cmovncq %[hi], %[t1]\n\t"
        "cmovncq %%rdx, %[t2]\n\t"
        "cmovncq %[p], %[t3]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [top] "=&r"(top), [lo] "=&r"(lo), [hi] "=&r"(hi), [p] "+&r"(product)
        : [m] "r"(mod), [m0inv] "rm"(m0inv)
        : "rdx", "cc", "memory"
    );
#undef X64_MR4_ADX_STEP
    result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mont_mult_4_adx(uint64_t *result,
                                const uint64_t *a,
                                const uint64_t *b,
                                const uint64_t *mod,
                                uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, t4, t5, lo, hi;
#define X64_MM4_ADX_RED(U0, U1, U2, U3, U4, TOP) \
        "movq   %[" #U0 "], %%rdx\n\t" \
        "imulq  %[m0inv], %%rdx\n\t" \
        "xorl   %k[lo], %k[lo]\n\t" \
        "mulx   0(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "adcx   %[" #U0 "], %[" #U4 "]\n\t" \
        "adox   %[" #U0 "], %[" #TOP "]\n\t" \
        "adcx   %[" #U0 "], %[" #TOP "]\n\t"
#define X64_MM4_ADX_STEP(OFF, U0, U1, U2, U3, U4, TOP) \
        "movq   " #OFF "(%[a]), %%rdx\n\t" \
        "xorl   %k[" #TOP "], %k[" #TOP "]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adcx   %[lo], %[" #U4 "]\n\t" \
        "adox   %[lo], %[" #TOP "]\n\t" \
        "adcx   %[lo], %[" #TOP "]\n\t" \
        X64_MM4_ADX_RED(U0, U1, U2, U3, U4, TOP)
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   0(%[b]), %[t0], %[t1]\n\t"
        "mulx   8(%[b]), %[lo], %[t2]\n\t"
        "addq   %[lo], %[t1]\n\t"
        "mulx   16(%[b]), %[lo], %[t3]\n\t"
        "adcq   %[lo], %[t2]\n\t"
        "mulx   24(%[b]), %[lo], %[t4]\n\t"
        "adcq   %[lo], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        X64_MM4_ADX_RED(t0, t1, t2, t3, t4, t5)
        X64_MM4_ADX_STEP(8,  t1, t2, t3, t4, t5, t0)
        X64_MM4_ADX_STEP(16, t2, t3, t4, t5, t0, t1)
        X64_MM4_ADX_STEP(24, t3, t4, t5, t0, t1, t2)
        "movq    %[t4], %[lo]\n\t"
        "movq    %[t5], %[hi]\n\t"
        "movq    %[t0], %%rdx\n\t"
        "movq    %[t1], %[t3]\n\t"
        "subq    0(%[m]), %[lo]\n\t"
        "sbbq    8(%[m]), %[hi]\n\t"
        "sbbq    16(%[m]), %%rdx\n\t"
        "sbbq    24(%[m]), %[t3]\n\t"
        "sbbq    $0, %[t2]\n\t"
        "cmovncq %[lo], %[t4]\n\t"
        "cmovncq %[hi], %[t5]\n\t"
        "cmovncq %%rdx, %[t0]\n\t"
        "cmovncq %[t3], %[t1]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(a), [b] "r"(b), [m] "r"(mod), [m0inv] "rm"(m0inv)
        : "rdx", "cc", "memory"
    );
#undef X64_MM4_ADX_RED
#undef X64_MM4_ADX_STEP
    result[0] = t4; result[1] = t5; result[2] = t0; result[3] = t1;
}
#endif /* uECC_X64_CAN_ADX */

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_mont_redc_4_base(uint64_t *result,
                                 const uint64_t *product,
                                 const uint64_t *mod,
                                 uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, top, c0, q;
#define X64_MR4_BASE_STEP(OFF, U0, U1, U2, U3) \
        "movq   %[" #U0 "], %%rax\n\t" \
        "imulq  %[m0inv], %%rax\n\t" \
        "movq   %%rax, %[q]\n\t" \
        "mulq   0(%[m])\n\t" \
        "addq   %%rax, %[" #U0 "]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   8(%[m])\n\t" \
        "addq   %[c0], %[" #U1 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   16(%[m])\n\t" \
        "addq   %[c0], %[" #U2 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U2 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   24(%[m])\n\t" \
        "addq   %[c0], %[" #U3 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U3 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[p]), %[" #U0 "]\n\t" \
        "addq   %[top], %[" #U0 "]\n\t" \
        "movl   $0, %k[top]\n\t" \
        "adcq   $0, %[top]\n\t" \
        "addq   %[c0], %[" #U0 "]\n\t" \
        "adcq   $0, %[top]\n\t"
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "xorl   %k[top], %k[top]\n\t"
        X64_MR4_BASE_STEP(32, t0, t1, t2, t3)
        X64_MR4_BASE_STEP(40, t1, t2, t3, t0)
        X64_MR4_BASE_STEP(48, t2, t3, t0, t1)
        X64_MR4_BASE_STEP(56, t3, t0, t1, t2)
        "movq    %[t0], %[c0]\n\t"
        "movq    %[t1], %[q]\n\t"
        "movq    %[t2], %%rax\n\t"
        "movq    %[t3], %%rdx\n\t"
        "subq    0(%[m]), %[c0]\n\t"
        "sbbq    8(%[m]), %[q]\n\t"
        "sbbq    16(%[m]), %%rax\n\t"
        "sbbq    24(%[m]), %%rdx\n\t"
        "sbbq    $0, %[top]\n\t"
        "cmovncq %[c0], %[t0]\n\t"
        "cmovncq %[q], %[t1]\n\t"
        "cmovncq %%rax, %[t2]\n\t"
        "cmovncq %%rdx, %[t3]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [top] "=&r"(top), [c0] "=&r"(c0), [q] "=&r"(q)
        : [p] "r"(product), [m] "r"(mod), [m0inv] "rm"(m0inv)
        : "rax", "rdx", "cc", "memory"
    );
#undef X64_MR4_BASE_STEP
    result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
}

uECC_MAYBE_UNUSED
static void x64_mont_mult_4_base(uint64_t *result,
                                 const uint64_t *a,
                                 const uint64_t *b,
                                 const uint64_t *mod,
                                 uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, t4, t5, c0, q;
#define X64_MM4_BASE_RED(U0, U1, U2, U3, U4, TOP) \
        "movq   %[" #U0 "], %%rax\n\t" \
        "imulq  %[m0inv], %%rax\n\t" \
        "movq   %%rax, %[q]\n\t" \
        "mulq   0(%[m])\n\t" \
        "addq   %%rax, %[" #U0 "]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   8(%[m])\n\t" \
        "addq   %[c0], %[" #U1 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   16(%[m])\n\t" \
        "addq   %[c0], %[" #U2 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U2 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   24(%[m])\n\t" \
        "addq   %[c0], %[" #U3 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U3 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "addq   %[c0], %[" #U4 "]\n\t" \
        "adcq   $0, %[" #TOP "]\n\t"
#define X64_MM4_BASE_STEP(OFF, U0, U1, U2, U3, U4, TOP) \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   0(%[b])\n\t" \
        "addq   %%rax, %[" #U0 "]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   8(%[b])\n\t" \
        "addq   %[c0], %[" #U1 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   16(%[b])\n\t" \
        "addq   %[c0], %[" #U2 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U2 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[a]), %%rax\n\t" \
        "mulq   24(%[b])\n\t" \
        "addq   %[c0], %[" #U3 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U3 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "xorl   %k[" #TOP "], %k[" #TOP "]\n\t" \
        "addq   %[c0], %[" #U4 "]\n\t" \
        "adcq   $0, %[" #TOP "]\n\t" \
        X64_MM4_BASE_RED(U0, U1, U2, U3, U4, TOP)
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "movq   %%rax, %[t0]\n\t"
        "movq   %%rdx, %[t1]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "xorl   %k[t2], %k[t2]\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   %%rdx, %[t2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "xorl   %k[t3], %k[t3]\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   %%rdx, %[t3]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "xorl   %k[t4], %k[t4]\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   %%rdx, %[t4]\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        X64_MM4_BASE_RED(t0, t1, t2, t3, t4, t5)
        X64_MM4_BASE_STEP(8,  t1, t2, t3, t4, t5, t0)
        X64_MM4_BASE_STEP(16, t2, t3, t4, t5, t0, t1)
        X64_MM4_BASE_STEP(24, t3, t4, t5, t0, t1, t2)
        "movq    %[t4], %[c0]\n\t"
        "movq    %[t5], %[q]\n\t"
        "movq    %[t0], %%rax\n\t"
        "movq    %[t1], %%rdx\n\t"
        "subq    0(%[m]), %[c0]\n\t"
        "sbbq    8(%[m]), %[q]\n\t"
        "sbbq    16(%[m]), %%rax\n\t"
        "sbbq    24(%[m]), %%rdx\n\t"
        "sbbq    $0, %[t2]\n\t"
        "cmovncq %[c0], %[t4]\n\t"
        "cmovncq %[q], %[t5]\n\t"
        "cmovncq %%rax, %[t0]\n\t"
        "cmovncq %%rdx, %[t1]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [c0] "=&r"(c0), [q] "=&r"(q)
        : [a] "r"(a), [b] "r"(b), [m] "r"(mod), [m0inv] "m"(m0inv)
        : "rax", "rdx", "cc", "memory"
    );
#undef X64_MM4_BASE_RED
#undef X64_MM4_BASE_STEP
    result[0] = t4; result[1] = t5; result[2] = t0; result[3] = t1;
}
#endif /* !uECC_X64_STATIC_ADX */
#endif /* uECC_X64_NEED_4 */

#if uECC_X64_NEED_6
#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mont_redc_6_adx(uint64_t *result,
                                const uint64_t *product,
                                const uint64_t *mod,
                                uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, t4, t5, top, lo, hi;
#define X64_MR6_ADX_STEP(OFF, U0, U1, U2, U3, U4, U5) \
        "movq   %[" #U0 "], %%rdx\n\t" \
        "imulq  %[m0inv], %%rdx\n\t" \
        "xorl   %k[lo], %k[lo]\n\t" \
        "mulx   0(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "mulx   32(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U4 "]\n\t" \
        "adox   %[hi], %[" #U5 "]\n\t" \
        "mulx   40(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U5 "]\n\t" \
        "adox   %[" #U0 "], %[hi]\n\t" \
        "adcx   %[" #U0 "], %[hi]\n\t" \
        "movq   " #OFF "(%[p]), %[" #U0 "]\n\t" \
        "addq   %[top], %[" #U0 "]\n\t" \
        "movl   $0, %k[top]\n\t" \
        "adcq   $0, %[top]\n\t" \
        "addq   %[hi], %[" #U0 "]\n\t" \
        "adcq   $0, %[top]\n\t"
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "movq   32(%[p]), %[t4]\n\t"
        "movq   40(%[p]), %[t5]\n\t"
        "xorl   %k[top], %k[top]\n\t"
        X64_MR6_ADX_STEP(48, t0, t1, t2, t3, t4, t5)
        X64_MR6_ADX_STEP(56, t1, t2, t3, t4, t5, t0)
        X64_MR6_ADX_STEP(64, t2, t3, t4, t5, t0, t1)
        X64_MR6_ADX_STEP(72, t3, t4, t5, t0, t1, t2)
        X64_MR6_ADX_STEP(80, t4, t5, t0, t1, t2, t3)
        X64_MR6_ADX_STEP(88, t5, t0, t1, t2, t3, t4)
        "movq    %[t0], %%xmm0\n\t"
        "movq    %[t1], %%xmm1\n\t"
        "movq    %[t2], %%xmm2\n\t"
        "movq    %[t3], %%xmm3\n\t"
        "movq    %[t4], %%xmm4\n\t"
        "movq    %[t5], %%xmm5\n\t"
        "subq    0(%[m]), %[t0]\n\t"
        "sbbq    8(%[m]), %[t1]\n\t"
        "sbbq    16(%[m]), %[t2]\n\t"
        "sbbq    24(%[m]), %[t3]\n\t"
        "sbbq    32(%[m]), %[t4]\n\t"
        "sbbq    40(%[m]), %[t5]\n\t"
        "sbbq    $0, %[top]\n\t"
        "movq    %%xmm0, %[lo]\n\t"
        "cmovcq  %[lo], %[t0]\n\t"
        "movq    %%xmm1, %[lo]\n\t"
        "cmovcq  %[lo], %[t1]\n\t"
        "movq    %%xmm2, %[lo]\n\t"
        "cmovcq  %[lo], %[t2]\n\t"
        "movq    %%xmm3, %[lo]\n\t"
        "cmovcq  %[lo], %[t3]\n\t"
        "movq    %%xmm4, %[lo]\n\t"
        "cmovcq  %[lo], %[t4]\n\t"
        "movq    %%xmm5, %[lo]\n\t"
        "cmovcq  %[lo], %[t5]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [top] "=&r"(top), [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [p] "r"(product), [m] "r"(mod), [m0inv] "m"(m0inv)
        : "rdx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
#undef X64_MR6_ADX_STEP
    result[0] = t0; result[1] = t1; result[2] = t2;
    result[3] = t3; result[4] = t4; result[5] = t5;
}

/* Fused 6-word CIOS Montgomery multiply (BMI2+ADX, 13 GPRs, safe even at -O0):
   preloads a[1..5] into xmm6..xmm10 so 'a' pointer is freed before step 1. */
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_mont_mult_6_adx(uint64_t *result,
                                const uint64_t *a,
                                const uint64_t *b,
                                const uint64_t *mod,
                                uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, lo, hi;
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5];
#define X64_MM6_ADX_RED(U0, U1, U2, U3, U4, U5, U6) \
        "movq   %[m0inv], %%rdx\n\t" \
        "imulq  %[" #U0 "], %%rdx\n\t" \
        "xorl   %k[lo], %k[lo]\n\t" \
        "mulx   0(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "mulx   32(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U4 "]\n\t" \
        "adox   %[hi], %[" #U5 "]\n\t" \
        "mulx   40(%[m]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U5 "]\n\t" \
        "adox   %[hi], %[" #U6 "]\n\t" \
        "adcx   %[" #U0 "], %[" #U6 "]\n\t" \
        "adox   %[" #U0 "], %%rax\n\t" \
        "adcx   %[" #U0 "], %%rax\n\t"
#define X64_MM6_ADX_STEP(AXMM, U0, U1, U2, U3, U4, U5, U6) \
        "movq   " #AXMM ", %%rdx\n\t" \
        "movq   %%rax, %[" #U6 "]\n\t" \
        "xorl   %%eax, %%eax\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "mulx   32(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U4 "]\n\t" \
        "adox   %[hi], %[" #U5 "]\n\t" \
        "mulx   40(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U5 "]\n\t" \
        "adox   %[hi], %[" #U6 "]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adcx   %[lo], %[" #U6 "]\n\t" \
        "adox   %[lo], %%rax\n\t" \
        "adcx   %[lo], %%rax\n\t" \
        X64_MM6_ADX_RED(U0, U1, U2, U3, U4, U5, U6)
    __asm__ volatile (
        "movq   %[a0], %%rdx\n\t"
        "mulx   0(%[b]), %[t0], %[t1]\n\t"
        "mulx   8(%[b]), %[lo], %[t2]\n\t"
        "addq   %[lo], %[t1]\n\t"
        "mulx   16(%[b]), %[lo], %[t3]\n\t"
        "adcq   %[lo], %[t2]\n\t"
        "mulx   24(%[b]), %[lo], %[t4]\n\t"
        "adcq   %[lo], %[t3]\n\t"
        "mulx   32(%[b]), %[lo], %[t5]\n\t"
        "adcq   %[lo], %[t4]\n\t"
        "mulx   40(%[b]), %[lo], %[t6]\n\t"
        "adcq   %[lo], %[t5]\n\t"
        "adcq   $0, %[t6]\n\t"
        "xorl   %%eax, %%eax\n\t"
        X64_MM6_ADX_RED(t0, t1, t2, t3, t4, t5, t6)
        X64_MM6_ADX_STEP(%[a1], t1, t2, t3, t4, t5, t6, t0)
        X64_MM6_ADX_STEP(%[a2], t2, t3, t4, t5, t6, t0, t1)
        X64_MM6_ADX_STEP(%[a3], t3, t4, t5, t6, t0, t1, t2)
        X64_MM6_ADX_STEP(%[a4], t4, t5, t6, t0, t1, t2, t3)
        X64_MM6_ADX_STEP(%[a5], t5, t6, t0, t1, t2, t3, t4)
        "movq    %[t6], %%xmm0\n\t"
        "movq    %[t0], %%xmm1\n\t"
        "movq    %[t1], %%xmm2\n\t"
        "movq    %[t2], %%xmm3\n\t"
        "movq    %[t3], %%xmm4\n\t"
        "movq    %[t4], %%xmm5\n\t"
        "subq    0(%[m]), %[t6]\n\t"
        "sbbq    8(%[m]), %[t0]\n\t"
        "sbbq    16(%[m]), %[t1]\n\t"
        "sbbq    24(%[m]), %[t2]\n\t"
        "sbbq    32(%[m]), %[t3]\n\t"
        "sbbq    40(%[m]), %[t4]\n\t"
        "sbbq    $0, %%rax\n\t"
        "movq    %%xmm0, %[lo]\n\t"
        "cmovcq  %[lo], %[t6]\n\t"
        "movq    %%xmm1, %[lo]\n\t"
        "cmovcq  %[lo], %[t0]\n\t"
        "movq    %%xmm2, %[lo]\n\t"
        "cmovcq  %[lo], %[t1]\n\t"
        "movq    %%xmm3, %[lo]\n\t"
        "cmovcq  %[lo], %[t2]\n\t"
        "movq    %%xmm4, %[lo]\n\t"
        "cmovcq  %[lo], %[t3]\n\t"
        "movq    %%xmm5, %[lo]\n\t"
        "cmovcq  %[lo], %[t4]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [b] "r"(b), [m] "r"(mod), [m0inv] "x"(m0inv),
          [a0] "x"(a0), [a1] "x"(a1), [a2] "x"(a2), [a3] "x"(a3), [a4] "x"(a4), [a5] "x"(a5)
        : "rax", "rdx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "cc", "memory"
    );
#undef X64_MM6_ADX_RED
#undef X64_MM6_ADX_STEP
    result[0] = t6; result[1] = t0; result[2] = t1;
    result[3] = t2; result[4] = t3; result[5] = t4;
}
#endif /* uECC_X64_CAN_ADX */

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_mont_redc_6_base(uint64_t *result,
                                 const uint64_t *product,
                                 const uint64_t *mod,
                                 uint64_t m0inv) {
    uint64_t t0, t1, t2, t3, t4, t5, top, c0, q;
#define X64_MR6_BASE_STEP(OFF, U0, U1, U2, U3, U4, U5) \
        "movq   %[" #U0 "], %%rax\n\t" \
        "imulq  %[m0inv], %%rax\n\t" \
        "movq   %%rax, %[q]\n\t" \
        "mulq   0(%[m])\n\t" \
        "addq   %%rax, %[" #U0 "]\n\t" \
        "movq   %%rdx, %[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   8(%[m])\n\t" \
        "addq   %[c0], %[" #U1 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   16(%[m])\n\t" \
        "addq   %[c0], %[" #U2 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U2 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   24(%[m])\n\t" \
        "addq   %[c0], %[" #U3 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U3 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   32(%[m])\n\t" \
        "addq   %[c0], %[" #U4 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U4 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   %[q], %%rax\n\t" \
        "mulq   40(%[m])\n\t" \
        "addq   %[c0], %[" #U5 "]\n\t" \
        "movl   $0, %k[c0]\n\t" \
        "adcq   $0, %[c0]\n\t" \
        "addq   %%rax, %[" #U5 "]\n\t" \
        "adcq   %%rdx, %[c0]\n\t" \
        "movq   " #OFF "(%[p]), %[" #U0 "]\n\t" \
        "addq   %[top], %[" #U0 "]\n\t" \
        "movl   $0, %k[top]\n\t" \
        "adcq   $0, %[top]\n\t" \
        "addq   %[c0], %[" #U0 "]\n\t" \
        "adcq   $0, %[top]\n\t"
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "movq   32(%[p]), %[t4]\n\t"
        "movq   40(%[p]), %[t5]\n\t"
        "xorl   %k[top], %k[top]\n\t"
        X64_MR6_BASE_STEP(48, t0, t1, t2, t3, t4, t5)
        X64_MR6_BASE_STEP(56, t1, t2, t3, t4, t5, t0)
        X64_MR6_BASE_STEP(64, t2, t3, t4, t5, t0, t1)
        X64_MR6_BASE_STEP(72, t3, t4, t5, t0, t1, t2)
        X64_MR6_BASE_STEP(80, t4, t5, t0, t1, t2, t3)
        X64_MR6_BASE_STEP(88, t5, t0, t1, t2, t3, t4)
        "movq    %[t0], %%xmm0\n\t"
        "movq    %[t1], %%xmm1\n\t"
        "movq    %[t2], %%xmm2\n\t"
        "movq    %[t3], %%xmm3\n\t"
        "movq    %[t4], %%xmm4\n\t"
        "movq    %[t5], %%xmm5\n\t"
        "subq    0(%[m]), %[t0]\n\t"
        "sbbq    8(%[m]), %[t1]\n\t"
        "sbbq    16(%[m]), %[t2]\n\t"
        "sbbq    24(%[m]), %[t3]\n\t"
        "sbbq    32(%[m]), %[t4]\n\t"
        "sbbq    40(%[m]), %[t5]\n\t"
        "sbbq    $0, %[top]\n\t"
        "movq    %%xmm0, %[c0]\n\t"
        "cmovcq  %[c0], %[t0]\n\t"
        "movq    %%xmm1, %[c0]\n\t"
        "cmovcq  %[c0], %[t1]\n\t"
        "movq    %%xmm2, %[c0]\n\t"
        "cmovcq  %[c0], %[t2]\n\t"
        "movq    %%xmm3, %[c0]\n\t"
        "cmovcq  %[c0], %[t3]\n\t"
        "movq    %%xmm4, %[c0]\n\t"
        "cmovcq  %[c0], %[t4]\n\t"
        "movq    %%xmm5, %[c0]\n\t"
        "cmovcq  %[c0], %[t5]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [top] "=&r"(top), [c0] "=&r"(c0), [q] "=&r"(q)
        : [p] "r"(product), [m] "r"(mod), [m0inv] "m"(m0inv)
        : "rax", "rdx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
#undef X64_MR6_BASE_STEP
    result[0] = t0; result[1] = t1; result[2] = t2;
    result[3] = t3; result[4] = t4; result[5] = t5;
}
#endif /* !uECC_X64_STATIC_ADX */
#endif /* uECC_X64_NEED_6 */

uECC_MAYBE_UNUSED
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
#if uECC_X64_NEED_4
    if (num_words == 4) {
#if uECC_X64_STATIC_ADX
        x64_mont_redc_4_adx(result, product, mod, (uint64_t)m0inv);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { x64_mont_redc_4_adx(result, product, mod, (uint64_t)m0inv); }
        else { x64_mont_redc_4_base(result, product, mod, (uint64_t)m0inv); }
#else
        x64_mont_redc_4_base(result, product, mod, (uint64_t)m0inv);
#endif
        return;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
#if uECC_X64_STATIC_ADX
        x64_mont_redc_6_adx(result, product, mod, (uint64_t)m0inv);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { x64_mont_redc_6_adx(result, product, mod, (uint64_t)m0inv); }
        else { x64_mont_redc_6_base(result, product, mod, (uint64_t)m0inv); }
#else
        x64_mont_redc_6_base(result, product, mod, (uint64_t)m0inv);
#endif
        return;
    }
#endif
    {
        uECC_word_t tmp[uECC_MAX_WORDS];
        uECC_word_t top_carry = 0;
        uECC_word_t inv = (uECC_word_t)m0inv;
        uECC_word_t borrow, mask;
        wordcount_t i, j;
        for (i = 0; i < num_words; ++i) {
            uECC_word_t m = product[i] * inv;
            uECC_word_t carry = 0;
            uECC_word_t s1, c1, s2, c2;
            for (j = 0; j < num_words; ++j) {
                uint64_t lo, hi;
                __asm__ volatile (
                    "mulq %[mj]\n\t"
                    : "=a"(lo), "=d"(hi)
                    : "a"(m), [mj] "rm"(mod[j])
                    : "cc"
                );
                s1 = product[i + j] + lo;
                c1 = (s1 < lo);
                s2 = s1 + carry;
                c2 = (s2 < carry);
                product[i + j] = s2;
                carry = hi + c1 + c2;
            }
            s1 = product[i + num_words] + carry;
            c1 = (s1 < carry);
            s2 = s1 + top_carry;
            c2 = (s2 < top_carry);
            product[i + num_words] = s2;
            top_carry = c1 + c2;
        }
        borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
        mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1));
        uECC_BARRIER_R(mask);
        for (i = 0; i < num_words; ++i) {
            result[i] = (product[num_words + i] & mask) | (tmp[i] & ~mask);
        }
    }
}
#define asm_mont_redc 1

uECC_MAYBE_UNUSED
static void uECC_vli_mont_mult(uECC_word_t *result,
                               const uECC_word_t *left,
                               const uECC_word_t *right,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
#if uECC_X64_NEED_4
    if (num_words == 4) {
#if uECC_X64_STATIC_ADX
        x64_mont_mult_4_adx(result, left, right, mod, (uint64_t)m0inv);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { x64_mont_mult_4_adx(result, left, right, mod, (uint64_t)m0inv); }
        else { x64_mont_mult_4_base(result, left, right, mod, (uint64_t)m0inv); }
#else
        x64_mont_mult_4_base(result, left, right, mod, (uint64_t)m0inv);
#endif
        return;
    }
#endif
#if uECC_X64_NEED_6
    if (num_words == 6) {
#if uECC_X64_STATIC_ADX
        x64_mont_mult_6_adx(result, left, right, mod, (uint64_t)m0inv);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) {
            x64_mont_mult_6_adx(result, left, right, mod, (uint64_t)m0inv);
        } else {
            uint64_t prod[12];
            x64_mult_6_base(prod, left, right);
            x64_mont_redc_6_base(result, prod, mod, (uint64_t)m0inv);
        }
#else
        uint64_t prod[12];
        x64_mult_6_base(prod, left, right);
        x64_mont_redc_6_base(result, prod, mod, (uint64_t)m0inv);
#endif
        return;
    }
#endif
    {
        uECC_word_t prod[2 * uECC_MAX_WORDS];
        uECC_vli_mult(prod, left, right, num_words);
        uECC_vli_mont_redc(result, prod, mod, m0inv, num_words);
    }
}
#define asm_mont_mult 1

#endif /* uECC_USE_MONT_REDC */

/* ============================================================================
   secp256r1 Montgomery fast reduction & fused field mult/square (ADX + baseline)
   ============================================================================ */

#if uECC_USE_P256_MONT

#if uECC_X64_CAN_ADX
#define X64_P256_MONT_REDUCE_ADX \
        "movabsq $0xFFFFFFFF00000001, %%rdx\n\t" \
        "mulx   %[t0], %[lo], %[hi]\n\t" \
        "movq   %[t0], %%rax\n\t" \
        "shlq   $32, %%rax\n\t" \
        "shrq   $32, %[t0]\n\t" \
        "addq   %%rax, %[t1]\n\t" \
        "adcq   %[t0], %[t2]\n\t" \
        "adcq   %[lo], %[t3]\n\t" \
        "adcq   %[hi], %[t4]\n\t" \
        "movl   $0, %k[t0]\n\t" \
        "adcq   $0, %[t0]\n\t" \
        "mulx   %[t1], %[lo], %[hi]\n\t" \
        "movq   %[t1], %%rax\n\t" \
        "shlq   $32, %%rax\n\t" \
        "shrq   $32, %[t1]\n\t" \
        "leaq   (%[hi], %[t0]), %[hi]\n\t" \
        "addq   %%rax, %[t2]\n\t" \
        "adcq   %[t1], %[t3]\n\t" \
        "adcq   %[lo], %[t4]\n\t" \
        "adcq   %[hi], %[t5]\n\t" \
        "movl   $0, %k[t1]\n\t" \
        "adcq   $0, %[t1]\n\t" \
        "mulx   %[t2], %[lo], %[hi]\n\t" \
        "movq   %[t2], %%rax\n\t" \
        "shlq   $32, %%rax\n\t" \
        "shrq   $32, %[t2]\n\t" \
        "leaq   (%[hi], %[t1]), %[hi]\n\t" \
        "addq   %%rax, %[t3]\n\t" \
        "adcq   %[t2], %[t4]\n\t" \
        "adcq   %[lo], %[t5]\n\t" \
        "adcq   %[hi], %[t6]\n\t" \
        "movl   $0, %k[t2]\n\t" \
        "adcq   $0, %[t2]\n\t" \
        "mulx   %[t3], %[lo], %[hi]\n\t" \
        "movq   %[t3], %%rax\n\t" \
        "shlq   $32, %%rax\n\t" \
        "shrq   $32, %[t3]\n\t" \
        "leaq   (%[hi], %[t2]), %[hi]\n\t" \
        "addq   %%rax, %[t4]\n\t" \
        "adcq   %[t3], %[t5]\n\t" \
        "adcq   %[lo], %[t6]\n\t" \
        "adcq   %[hi], %[t7]\n\t" \
        "movl   $0, %k[t3]\n\t" \
        "adcq   $0, %[t3]\n\t" \
        "movq    %[t4], %[t0]\n\t" \
        "movq    %[t5], %[t1]\n\t" \
        "movq    %[t6], %[t2]\n\t" \
        "movq    %[t7], %%rax\n\t" \
        "subq    $-1, %[t0]\n\t" \
        "movl    $0xFFFFFFFF, %k[hi]\n\t" \
        "sbbq    %[hi], %[t1]\n\t" \
        "sbbq    $0, %[t2]\n\t" \
        "sbbq    %%rdx, %%rax\n\t" \
        "sbbq    $0, %[t3]\n\t" \
        "cmovncq %[t0], %[t4]\n\t" \
        "cmovncq %[t1], %[t5]\n\t" \
        "cmovncq %[t2], %[t6]\n\t" \
        "cmovncq %%rax, %[t7]\n\t"

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_p256_mmod_adx(uECC_word_t *result, const uECC_word_t *product) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "movq   32(%[p]), %[t4]\n\t"
        "movq   40(%[p]), %[t5]\n\t"
        "movq   48(%[p]), %[t6]\n\t"
        "movq   56(%[p]), %[t7]\n\t"
        X64_P256_MONT_REDUCE_ADX
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [p] "r"(product)
        : "rax", "rdx", "cc", "memory"
    );
    result[0] = t4; result[1] = t5; result[2] = t6; result[3] = t7;
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_p256_mul_adx(uECC_word_t *result,
                             const uECC_word_t *left,
                             const uECC_word_t *right) {
    uint64_t t0, t1, t2, t3, t4, t5, lo, hi;
    uint64_t p3 = 0xFFFFFFFF00000001ull;
#define X64_P256_CIOS_RED_ADX(U0, U1, U2, U3, U4, TOP) \
        "movq   %[p3], %%rdx\n\t" \
        "mulx   %[" #U0 "], %[lo], %[hi]\n\t" \
        "movq   %[" #U0 "], %%rax\n\t" \
        "shlq   $32, %%rax\n\t" \
        "shrq   $32, %[" #U0 "]\n\t" \
        "addq   %%rax, %[" #U1 "]\n\t" \
        "adcq   %[" #U0 "], %[" #U2 "]\n\t" \
        "adcq   %[lo], %[" #U3 "]\n\t" \
        "adcq   %[hi], %[" #U4 "]\n\t" \
        "adcq   $0, %[" #TOP "]\n\t"
#define X64_P256_CIOS_STEP_ADX(OFF, U0, U1, U2, U3, U4, TOP) \
        "movq   " #OFF "(%[a]), %%rdx\n\t" \
        "xorl   %k[" #TOP "], %k[" #TOP "]\n\t" \
        "mulx   0(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U0 "]\n\t" \
        "adox   %[hi], %[" #U1 "]\n\t" \
        "mulx   8(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U1 "]\n\t" \
        "adox   %[hi], %[" #U2 "]\n\t" \
        "mulx   16(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U2 "]\n\t" \
        "adox   %[hi], %[" #U3 "]\n\t" \
        "mulx   24(%[b]), %[lo], %[hi]\n\t" \
        "adcx   %[lo], %[" #U3 "]\n\t" \
        "adox   %[hi], %[" #U4 "]\n\t" \
        "movl   $0, %k[lo]\n\t" \
        "adcx   %[lo], %[" #U4 "]\n\t" \
        "adox   %[lo], %[" #TOP "]\n\t" \
        "adcx   %[lo], %[" #TOP "]\n\t" \
        X64_P256_CIOS_RED_ADX(U0, U1, U2, U3, U4, TOP)
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   0(%[b]), %[t0], %[t1]\n\t"
        "mulx   8(%[b]), %[lo], %[t2]\n\t"
        "addq   %[lo], %[t1]\n\t"
        "mulx   16(%[b]), %[lo], %[t3]\n\t"
        "adcq   %[lo], %[t2]\n\t"
        "mulx   24(%[b]), %[lo], %[t4]\n\t"
        "adcq   %[lo], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        X64_P256_CIOS_RED_ADX(t0, t1, t2, t3, t4, t5)
        X64_P256_CIOS_STEP_ADX(8,  t1, t2, t3, t4, t5, t0)
        X64_P256_CIOS_STEP_ADX(16, t2, t3, t4, t5, t0, t1)
        X64_P256_CIOS_STEP_ADX(24, t3, t4, t5, t0, t1, t2)
        "movq    %[t4], %[lo]\n\t"
        "movq    %[t5], %[hi]\n\t"
        "movq    %[t0], %%rax\n\t"
        "movl    $0xFFFFFFFF, %k[t3]\n\t"
        "subq    $-1, %[lo]\n\t"
        "sbbq    %[t3], %[hi]\n\t"
        "sbbq    $0, %%rax\n\t"
        "movq    %[t1], %[t3]\n\t"
        "sbbq    %%rdx, %[t3]\n\t"
        "sbbq    $0, %[t2]\n\t"
        "cmovncq %[lo], %[t4]\n\t"
        "cmovncq %[hi], %[t5]\n\t"
        "cmovncq %%rax, %[t0]\n\t"
        "cmovncq %[t3], %[t1]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),
          [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(left), [b] "r"(right), [p3] "r"(p3)
        : "rax", "rdx", "cc", "memory"
    );
#undef X64_P256_CIOS_RED_ADX
#undef X64_P256_CIOS_STEP_ADX
    result[0] = t4; result[1] = t5; result[2] = t0; result[3] = t1;
}

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_p256_sqr_adx(uECC_word_t *result, const uECC_word_t *left) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        X64_SQR4_TO_REGS_ADX
        X64_P256_MONT_REDUCE_ADX
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(left)
        : "rax", "rdx", "cc", "memory"
    );
    result[0] = t4; result[1] = t5; result[2] = t6; result[3] = t7;
}
#endif
#endif /* uECC_X64_CAN_ADX */

#if !uECC_X64_STATIC_ADX
#define X64_P256_MONT_STEP0(Q, R1, R2, R3, R4, LO, HI) \
        "movq   %[" #Q "], %[" #LO "]\n\t" \
        "shlq   $32, %[" #LO "]\n\t" \
        "movq   %[" #Q "], %[" #HI "]\n\t" \
        "shrq   $32, %[" #HI "]\n\t" \
        "movq   %[" #Q "], %%rdx\n\t" \
        "subq   %[" #LO "], %[" #Q "]\n\t" \
        "sbbq   %[" #HI "], %%rdx\n\t" \
        "addq   %[" #LO "], %[" #R1 "]\n\t" \
        "adcq   %[" #HI "], %[" #R2 "]\n\t" \
        "adcq   %[" #Q "], %[" #R3 "]\n\t" \
        "adcq   %%rdx, %[" #R4 "]\n\t" \
        "movl   $0, %k[" #Q "]\n\t" \
        "adcq   $0, %[" #Q "]\n\t"

#define X64_P256_MONT_STEP(Q, PC, R1, R2, R3, R4, LO, HI) \
        "movq   %[" #Q "], %[" #LO "]\n\t" \
        "shlq   $32, %[" #LO "]\n\t" \
        "movq   %[" #Q "], %[" #HI "]\n\t" \
        "shrq   $32, %[" #HI "]\n\t" \
        "movq   %[" #Q "], %%rdx\n\t" \
        "subq   %[" #LO "], %[" #Q "]\n\t" \
        "sbbq   %[" #HI "], %%rdx\n\t" \
        "addq   %[" #PC "], %%rdx\n\t" \
        "addq   %[" #LO "], %[" #R1 "]\n\t" \
        "adcq   %[" #HI "], %[" #R2 "]\n\t" \
        "adcq   %[" #Q "], %[" #R3 "]\n\t" \
        "adcq   %%rdx, %[" #R4 "]\n\t" \
        "movl   $0, %k[" #Q "]\n\t" \
        "adcq   $0, %[" #Q "]\n\t"

#define X64_P256_MONT_REDUCE_ALL(Q0, LO, HI) \
        X64_P256_MONT_STEP0(Q0,     t1, t2, t3, t4, LO, HI) \
        X64_P256_MONT_STEP(t1, Q0,  t2, t3, t4, t5, LO, HI) \
        X64_P256_MONT_STEP(t2, t1,  t3, t4, t5, t6, LO, HI) \
        X64_P256_MONT_STEP(t3, t2,  t4, t5, t6, t7, LO, HI) \
        "movq    %[t4], %[" #Q0 "]\n\t" \
        "movq    %[t5], %[t1]\n\t" \
        "movq    %[t6], %[t2]\n\t" \
        "movq    %[t7], %[" #LO "]\n\t" \
        "subq    $-1, %[" #Q0 "]\n\t" \
        "movl    $0xFFFFFFFF, %k[" #HI "]\n\t" \
        "sbbq    %[" #HI "], %[t1]\n\t" \
        "sbbq    $0, %[t2]\n\t" \
        "movabsq $0xFFFFFFFF00000001, %%rdx\n\t" \
        "sbbq    %%rdx, %[" #LO "]\n\t" \
        "sbbq    $0, %[t3]\n\t" \
        "cmovncq %[" #Q0 "], %[t4]\n\t" \
        "cmovncq %[t1], %[t5]\n\t" \
        "cmovncq %[t2], %[t6]\n\t" \
        "cmovncq %[" #LO "], %[t7]\n\t"

uECC_MAYBE_UNUSED
static void x64_p256_mmod_base(uECC_word_t *result, const uECC_word_t *product) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "movq   32(%[p]), %[t4]\n\t"
        "movq   40(%[p]), %[t5]\n\t"
        "movq   48(%[p]), %[t6]\n\t"
        "movq   56(%[p]), %[t7]\n\t"
        X64_P256_MONT_REDUCE_ALL(t0, lo, hi)
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [p] "r"(product)
        : "rax", "rdx", "cc", "memory"
    );
    result[0] = t4; result[1] = t5; result[2] = t6; result[3] = t7;
}

uECC_MAYBE_UNUSED
static void x64_p256_mul_base(uECC_word_t *result,
                              const uECC_word_t *left,
                              const uECC_word_t *right) {
    uint64_t t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        X64_MUL4_TO_XMM0_REGS_BASE
        "movq   %%xmm0, %[c0]\n\t"
        "movq   %[c0], %%rax\n\t"
        "shlq   $32, %%rax\n\t"
        "movq   %[c0], %[c1]\n\t"
        "shrq   $32, %[c1]\n\t"
        "movq   %[c0], %%rdx\n\t"
        "subq   %%rax, %[c0]\n\t"
        "sbbq   %[c1], %%rdx\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   %[c1], %[t2]\n\t"
        "adcq   %[c0], %[t3]\n\t"
        "adcq   %%rdx, %[t4]\n\t"
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   %[t1], %%rax\n\t"
        "shlq   $32, %%rax\n\t"
        "movq   %[t1], %[c1]\n\t"
        "shrq   $32, %[c1]\n\t"
        "movq   %[t1], %%rdx\n\t"
        "subq   %%rax, %[t1]\n\t"
        "sbbq   %[c1], %%rdx\n\t"
        "addq   %[c0], %%rdx\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   %[c1], %[t3]\n\t"
        "adcq   %[t1], %[t4]\n\t"
        "adcq   %%rdx, %[t5]\n\t"
        "movl   $0, %k[t1]\n\t"
        "adcq   $0, %[t1]\n\t"
        "movq   %[t2], %%rax\n\t"
        "shlq   $32, %%rax\n\t"
        "movq   %[t2], %[c1]\n\t"
        "shrq   $32, %[c1]\n\t"
        "movq   %[t2], %%rdx\n\t"
        "subq   %%rax, %[t2]\n\t"
        "sbbq   %[c1], %%rdx\n\t"
        "addq   %[t1], %%rdx\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   %[c1], %[t4]\n\t"
        "adcq   %[t2], %[t5]\n\t"
        "adcq   %%rdx, %[t6]\n\t"
        "movl   $0, %k[t2]\n\t"
        "adcq   $0, %[t2]\n\t"
        "movq   %[t3], %%rax\n\t"
        "shlq   $32, %%rax\n\t"
        "movq   %[t3], %[c1]\n\t"
        "shrq   $32, %[c1]\n\t"
        "movq   %[t3], %%rdx\n\t"
        "subq   %%rax, %[t3]\n\t"
        "sbbq   %[c1], %%rdx\n\t"
        "addq   %[t2], %%rdx\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   %[c1], %[t5]\n\t"
        "adcq   %[t3], %[t6]\n\t"
        "adcq   %%rdx, %[t7]\n\t"
        "movl   $0, %k[t3]\n\t"
        "adcq   $0, %[t3]\n\t"
        "movq    %[t4], %[c0]\n\t"
        "movq    %[t5], %[t1]\n\t"
        "movq    %[t6], %[t2]\n\t"
        "movq    %[t7], %%rax\n\t"
        "subq    $-1, %[c0]\n\t"
        "movl    $0xFFFFFFFF, %k[c1]\n\t"
        "sbbq    %[c1], %[t1]\n\t"
        "sbbq    $0, %[t2]\n\t"
        "movabsq $0xFFFFFFFF00000001, %%rdx\n\t"
        "sbbq    %%rdx, %%rax\n\t"
        "sbbq    $0, %[t3]\n\t"
        "cmovncq %[c0], %[t4]\n\t"
        "cmovncq %[t1], %[t5]\n\t"
        "cmovncq %[t2], %[t6]\n\t"
        "cmovncq %%rax, %[t7]\n\t"
        : [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(left), [b] "r"(right)
        : "rax", "rdx", "xmm0", "cc", "memory"
    );
    result[0] = t4; result[1] = t5; result[2] = t6; result[3] = t7;
}

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED
static void x64_p256_sqr_base(uECC_word_t *result, const uECC_word_t *left) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        X64_SQR4_TO_REGS_BASE
        X64_P256_MONT_REDUCE_ALL(t0, c0, c1)
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(left)
        : "rax", "rdx", "cc", "memory"
    );
    result[0] = t4; result[1] = t5; result[2] = t6; result[3] = t7;
}
#endif
#endif /* !uECC_X64_STATIC_ADX */

uECC_MAYBE_UNUSED
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
#if uECC_X64_STATIC_ADX
    x64_p256_mmod_adx(result, product);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_p256_mmod_adx(result, product); } else { x64_p256_mmod_base(result, product); }
#else
    x64_p256_mmod_base(result, product);
#endif
}
#define asm_mmod_fast_secp256r1 1

uECC_MAYBE_UNUSED
static void vli_field_mult_secp256r1(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *right) {
#if uECC_X64_STATIC_ADX
    x64_p256_mul_adx(result, left, right);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_p256_mul_adx(result, left, right); } else { x64_p256_mul_base(result, left, right); }
#else
    x64_p256_mul_base(result, left, right);
#endif
}
#define asm_field_mult_secp256r1 1

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED
static void vli_field_square_secp256r1(uECC_word_t *result, const uECC_word_t *left) {
#if uECC_X64_STATIC_ADX
    x64_p256_sqr_adx(result, left);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_p256_sqr_adx(result, left); } else { x64_p256_sqr_base(result, left); }
#else
    x64_p256_sqr_base(result, left);
#endif
}
#define asm_field_square_secp256r1 1
#endif

#ifdef X64_P256_MONT_REDUCE_ADX
    #undef X64_P256_MONT_REDUCE_ADX
#endif
#ifdef X64_P256_MONT_STEP0
    #undef X64_P256_MONT_STEP0
    #undef X64_P256_MONT_STEP
    #undef X64_P256_MONT_REDUCE_ALL
#endif
#endif /* uECC_USE_P256_MONT */

/* ============================================================================
   secp256k1 Crandall fast reduction & fused field mult/square (ADX + baseline)
   ============================================================================ */

#if uECC_SUPPORTS_secp256k1

#if uECC_X64_CAN_ADX
#define X64_K256_REDUCE_ADX \
        "movabsq $0x1000003D1, %%rdx\n\t" \
        "xorl    %k[lo], %k[lo]\n\t" \
        "mulx    %[t4], %[lo], %[hi]\n\t" \
        "adcx    %[lo], %[t0]\n\t" \
        "adox    %[hi], %[t1]\n\t" \
        "mulx    %[t5], %[lo], %[hi]\n\t" \
        "adcx    %[lo], %[t1]\n\t" \
        "adox    %[hi], %[t2]\n\t" \
        "mulx    %[t6], %[lo], %[hi]\n\t" \
        "adcx    %[lo], %[t2]\n\t" \
        "adox    %[hi], %[t3]\n\t" \
        "mulx    %[t7], %[lo], %[hi]\n\t" \
        "adcx    %[lo], %[t3]\n\t" \
        "movl    $0, %k[lo]\n\t" \
        "adox    %[lo], %[hi]\n\t" \
        "adcx    %[lo], %[hi]\n\t" \
        "mulx    %[hi], %[lo], %[hi]\n\t" \
        "xorl    %k[t4], %k[t4]\n\t" \
        "addq    %[lo], %[t0]\n\t" \
        "adcq    %[hi], %[t1]\n\t" \
        "adcq    $0, %[t2]\n\t" \
        "adcq    $0, %[t3]\n\t" \
        "adcq    $0, %[t4]\n\t" \
        "movq    %[t0], %[t5]\n\t" \
        "movq    %[t1], %[t6]\n\t" \
        "movq    %[t2], %[t7]\n\t" \
        "movq    %[t3], %[lo]\n\t" \
        "addq    %%rdx, %[t5]\n\t" \
        "adcq    $0, %[t6]\n\t" \
        "adcq    $0, %[t7]\n\t" \
        "adcq    $0, %[lo]\n\t" \
        "adcq    $0, %[t4]\n\t" \
        "testq   %[t4], %[t4]\n\t" \
        "cmovnzq %[t5], %[t0]\n\t" \
        "cmovnzq %[t6], %[t1]\n\t" \
        "cmovnzq %[t7], %[t2]\n\t" \
        "cmovnzq %[lo], %[t3]\n\t"

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_k256_mmod_adx(uECC_word_t *result, const uECC_word_t *product) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        "movq   0(%[p]), %[t0]\n\t"
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "movq   32(%[p]), %[t4]\n\t"
        "movq   40(%[p]), %[t5]\n\t"
        "movq   48(%[p]), %[t6]\n\t"
        "movq   56(%[p]), %[t7]\n\t"
        X64_K256_REDUCE_ADX
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [p] "r"(product)
        : "rdx", "cc", "memory"
    );
    result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_k256_mul_adx(uECC_word_t *result,
                             const uECC_word_t *left,
                             const uECC_word_t *right) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        X64_MUL4_TO_REGS_ADX
        X64_K256_REDUCE_ADX
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(left), [b] "r"(right)
        : "rdx", "cc", "memory"
    );
    result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
}

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_k256_sqr_adx(uECC_word_t *result, const uECC_word_t *left) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        X64_SQR4_TO_REGS_ADX
        X64_K256_REDUCE_ADX
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(left)
        : "rdx", "cc", "memory"
    );
    result[0] = t0; result[1] = t1; result[2] = t2; result[3] = t3;
}
#endif
#endif /* uECC_X64_CAN_ADX */

#if !uECC_X64_STATIC_ADX
#define X64_K256_REDUCE_BASE(T0_SRC) \
        "movabsq $0x1000003D1, %[c0]\n\t" \
        "movq    %[t4], %%rax\n\t" \
        "mulq    %[c0]\n\t" \
        "movq    " T0_SRC ", %[t4]\n\t" \
        "movq    %%rdx, %[c1]\n\t" \
        "addq    %%rax, %[t4]\n\t" \
        "adcq    $0, %[c1]\n\t" \
        "movq    %[t5], %%rax\n\t" \
        "mulq    %[c0]\n\t" \
        "xorl    %k[t5], %k[t5]\n\t" \
        "addq    %[c1], %[t1]\n\t" \
        "adcq    $0, %[t5]\n\t" \
        "addq    %%rax, %[t1]\n\t" \
        "adcq    %%rdx, %[t5]\n\t" \
        "movq    %[t6], %%rax\n\t" \
        "mulq    %[c0]\n\t" \
        "xorl    %k[t6], %k[t6]\n\t" \
        "addq    %[t5], %[t2]\n\t" \
        "adcq    $0, %[t6]\n\t" \
        "addq    %%rax, %[t2]\n\t" \
        "adcq    %%rdx, %[t6]\n\t" \
        "movq    %[t7], %%rax\n\t" \
        "mulq    %[c0]\n\t" \
        "addq    %[t6], %[t3]\n\t" \
        "adcq    $0, %%rdx\n\t" \
        "addq    %%rax, %[t3]\n\t" \
        "adcq    $0, %%rdx\n\t" \
        "movq    %%rdx, %%rax\n\t" \
        "mulq    %[c0]\n\t" \
        "xorl    %k[c1], %k[c1]\n\t" \
        "addq    %%rax, %[t4]\n\t" \
        "adcq    %%rdx, %[t1]\n\t" \
        "adcq    $0, %[t2]\n\t" \
        "adcq    $0, %[t3]\n\t" \
        "adcq    $0, %[c1]\n\t" \
        "movq    %[t4], %[t5]\n\t" \
        "movq    %[t1], %[t6]\n\t" \
        "movq    %[t2], %[t7]\n\t" \
        "movq    %[t3], %%rax\n\t" \
        "addq    %[c0], %[t5]\n\t" \
        "adcq    $0, %[t6]\n\t" \
        "adcq    $0, %[t7]\n\t" \
        "adcq    $0, %%rax\n\t" \
        "adcq    $0, %[c1]\n\t" \
        "testq   %[c1], %[c1]\n\t" \
        "cmovnzq %[t5], %[t4]\n\t" \
        "cmovnzq %[t6], %[t1]\n\t" \
        "cmovnzq %[t7], %[t2]\n\t" \
        "cmovnzq %%rax, %[t3]\n\t"

uECC_MAYBE_UNUSED
static void x64_k256_mmod_base(uECC_word_t *result, const uECC_word_t *product) {
    uint64_t t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        "movq   8(%[p]), %[t1]\n\t"
        "movq   16(%[p]), %[t2]\n\t"
        "movq   24(%[p]), %[t3]\n\t"
        "movq   32(%[p]), %[t4]\n\t"
        "movq   40(%[p]), %[t5]\n\t"
        "movq   48(%[p]), %[t6]\n\t"
        "movq   56(%[p]), %[t7]\n\t"
        X64_K256_REDUCE_BASE("0(%[p])")
        : [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [p] "r"(product)
        : "rax", "rdx", "cc", "memory"
    );
    result[0] = t4; result[1] = t1; result[2] = t2; result[3] = t3;
}

uECC_MAYBE_UNUSED
static void x64_k256_mul_base(uECC_word_t *result,
                              const uECC_word_t *left,
                              const uECC_word_t *right) {
    uint64_t t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        X64_MUL4_TO_XMM0_REGS_BASE
        X64_K256_REDUCE_BASE("%%xmm0")
        : [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(left), [b] "r"(right)
        : "rax", "rdx", "xmm0", "cc", "memory"
    );
    result[0] = t4; result[1] = t1; result[2] = t2; result[3] = t3;
}

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED
static void x64_k256_sqr_base(uECC_word_t *result, const uECC_word_t *left) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        X64_SQR4_TO_REGS_BASE
        X64_K256_REDUCE_BASE("%[t0]")
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(left)
        : "rax", "rdx", "cc", "memory"
    );
    result[0] = t4; result[1] = t1; result[2] = t2; result[3] = t3;
}
#endif
#endif /* !uECC_X64_STATIC_ADX */

uECC_MAYBE_UNUSED
static void vli_mmod_fast_secp256k1(uECC_word_t *result, uECC_word_t *product) {
#if uECC_X64_STATIC_ADX
    x64_k256_mmod_adx(result, product);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_k256_mmod_adx(result, product); } else { x64_k256_mmod_base(result, product); }
#else
    x64_k256_mmod_base(result, product);
#endif
}
#define asm_mmod_fast_secp256k1 1

uECC_MAYBE_UNUSED
static void vli_field_mult_secp256k1(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *right) {
#if uECC_X64_STATIC_ADX
    x64_k256_mul_adx(result, left, right);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_k256_mul_adx(result, left, right); } else { x64_k256_mul_base(result, left, right); }
#else
    x64_k256_mul_base(result, left, right);
#endif
}
#define asm_field_mult_secp256k1 1

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED
static void vli_field_square_secp256k1(uECC_word_t *result, const uECC_word_t *left) {
#if uECC_X64_STATIC_ADX
    x64_k256_sqr_adx(result, left);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_k256_sqr_adx(result, left); } else { x64_k256_sqr_base(result, left); }
#else
    x64_k256_sqr_base(result, left);
#endif
}
#define asm_field_square_secp256k1 1
#endif

#ifdef X64_K256_REDUCE_ADX
    #undef X64_K256_REDUCE_ADX
#endif
#ifdef X64_K256_REDUCE_BASE
    #undef X64_K256_REDUCE_BASE
#endif
#endif /* uECC_SUPPORTS_secp256k1 */

/* ============================================================================
   secp160r1 native 64-bit constant-time fast reduction (p = 2^160 - 2^31 - 1)
   ============================================================================ */

#if uECC_SUPPORTS_secp160r1
uECC_MAYBE_UNUSED
static void vli_mmod_fast_secp160r1(uECC_word_t *result, uECC_word_t *product) {
    uint64_t r0, r1, r2, h0, h1, h2, s0, s1, s2;
    __asm__ volatile (
        "movq    0(%[p]), %[r0]\n\t"
        "movq    8(%[p]), %[r1]\n\t"
        "movl    16(%[p]), %k[r2]\n\t"
        "movq    20(%[p]), %[h0]\n\t"
        "movq    28(%[p]), %[h1]\n\t"
        "movl    36(%[p]), %k[h2]\n\t"
        "addq    %[h0], %[r0]\n\t"
        "adcq    %[h1], %[r1]\n\t"
        "adcq    %[h2], %[r2]\n\t"
        "movq    %[h2], %[s2]\n\t"
        "shldq   $31, %[h1], %[s2]\n\t"
        "movq    %[h1], %[s1]\n\t"
        "shldq   $31, %[h0], %[s1]\n\t"
        "movq    %[h0], %[s0]\n\t"
        "shlq    $31, %[s0]\n\t"
        "addq    %[s0], %[r0]\n\t"
        "adcq    %[s1], %[r1]\n\t"
        "adcq    %[s2], %[r2]\n\t"
        "movq    %[r2], %[h0]\n\t"
        "shrq    $32, %[h0]\n\t"
        "movl    %k[r2], %k[r2]\n\t"
        "movq    %[h0], %[s0]\n\t"
        "shlq    $31, %[s0]\n\t"
        "movq    %[h0], %[s1]\n\t"
        "shrq    $33, %[s1]\n\t"
        "addq    %[h0], %[r0]\n\t"
        "adcq    $0, %[r1]\n\t"
        "adcq    $0, %[r2]\n\t"
        "addq    %[s0], %[r0]\n\t"
        "adcq    %[s1], %[r1]\n\t"
        "adcq    $0, %[r2]\n\t"
        "movq    %[r2], %[h0]\n\t"
        "shrq    $32, %[h0]\n\t"
        "movl    %k[r2], %k[r2]\n\t"
        "movq    %[h0], %[s0]\n\t"
        "shlq    $31, %[s0]\n\t"
        "addq    %[h0], %[s0]\n\t"
        "addq    %[s0], %[r0]\n\t"
        "adcq    $0, %[r1]\n\t"
        "adcq    $0, %[r2]\n\t"
        "movq    %[r0], %[s0]\n\t"
        "movq    %[r1], %[s1]\n\t"
        "movq    %[r2], %[s2]\n\t"
        "movl    $0x80000001, %k[h0]\n\t"
        "addq    %[h0], %[s0]\n\t"
        "adcq    $0, %[s1]\n\t"
        "adcq    $0, %[s2]\n\t"
        "movq    %[s2], %[h1]\n\t"
        "shrq    $32, %[h1]\n\t"
        "movl    %k[s2], %k[s2]\n\t"
        "testq   %[h1], %[h1]\n\t"
        "cmovnzq %[s0], %[r0]\n\t"
        "cmovnzq %[s1], %[r1]\n\t"
        "cmovnzq %[s2], %[r2]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2),
          [h0] "=&r"(h0), [h1] "=&r"(h1), [h2] "=&r"(h2),
          [s0] "=&r"(s0), [s1] "=&r"(s1), [s2] "=&r"(s2)
        : [p] "r"(product), "m"(*(const uint64_t (*)[5])product)
        : "cc", "memory"
    );
    result[0] = r0; result[1] = r1; result[2] = r2;
}
#define asm_mmod_fast_secp160r1 1
#endif /* uECC_SUPPORTS_secp160r1 */

/* ============================================================================
   secp192r1 native 64-bit constant-time fast reduction (p = 2^192 - 2^64 - 1)
   ============================================================================ */

#if uECC_SUPPORTS_secp192r1
uECC_MAYBE_UNUSED
static void vli_mmod_fast_secp192r1(uECC_word_t *result, uECC_word_t *product) {
    uint64_t r0, r1, r2, t0, t1, t2, c;
    __asm__ volatile (
        "movq    0(%[p]), %[r0]\n\t"
        "movq    8(%[p]), %[r1]\n\t"
        "movq    16(%[p]), %[r2]\n\t"
        "movq    24(%[p]), %[t0]\n\t"
        "movq    32(%[p]), %[t1]\n\t"
        "movq    40(%[p]), %[t2]\n\t"
        "xorl    %k[c], %k[c]\n\t"
        "addq    %[t0], %[r0]\n\t"
        "adcq    %[t1], %[r1]\n\t"
        "adcq    %[t2], %[r2]\n\t"
        "adcq    $0, %[c]\n\t"
        "addq    %[t0], %[r1]\n\t"
        "adcq    %[t1], %[r2]\n\t"
        "adcq    $0, %[c]\n\t"
        "addq    %[t2], %[r0]\n\t"
        "adcq    %[t2], %[r1]\n\t"
        "adcq    $0, %[r2]\n\t"
        "adcq    $0, %[c]\n\t"
        "xorl    %k[t0], %k[t0]\n\t"
        "addq    %[c], %[r0]\n\t"
        "adcq    %[c], %[r1]\n\t"
        "adcq    $0, %[r2]\n\t"
        "adcq    $0, %[t0]\n\t"
        "movq    %[r0], %[t1]\n\t"
        "movq    %[r1], %[t2]\n\t"
        "movq    %[r2], %[c]\n\t"
        "addq    $1, %[t1]\n\t"
        "adcq    $1, %[t2]\n\t"
        "adcq    $0, %[c]\n\t"
        "adcq    $0, %[t0]\n\t"
        "testq   %[t0], %[t0]\n\t"
        "cmovnzq %[t1], %[r0]\n\t"
        "cmovnzq %[t2], %[r1]\n\t"
        "cmovnzq %[c], %[r2]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2),
          [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [c] "=&r"(c)
        : [p] "r"(product)
        : "cc", "memory"
    );
    result[0] = r0; result[1] = r1; result[2] = r2;
}
#define asm_mmod_fast_secp192r1 1
#endif /* uECC_SUPPORTS_secp192r1 */

/* ============================================================================
   secp224r1 native 64-bit constant-time fast reduction (p = 2^224 - 2^96 + 1)
   ============================================================================ */

#if uECC_SUPPORTS_secp224r1
uECC_MAYBE_UNUSED
static void vli_mmod_fast_secp224r1(uECC_word_t *result, uECC_word_t *product) {
    /* p224 = 2^224 - 2^96 + 1, so 2^224 == 2^96 - 1 (mod p224).
       Step 1: r = lo + hi*(2^96 - 1) = (lo + (hi << 96) - hi) mod 2^320.
               Exact value is in [0, 2^320 - 1], so mod-2^320 arithmetic is exact.
       Step 2: c1 = r >> 224 (< 2^96); r2 = r_lo + (c1 << 96) - c1 in [0, 2^224 + 2^192).
       Step 3: c2 = r2 >> 224 (in {0, 1}); r3 = r2_lo + (c2 << 96) - c2 in [0, 2^224).
       Step 4: conditional subtract p224 if r3 >= p224. */
    uint64_t r0, r1, r2, r3, r4, t0, t1, t2, t3;
    __asm__ volatile (
        "movq    0(%[p]), %[r0]\n\t"
        "movq    8(%[p]), %[r1]\n\t"
        "movq    16(%[p]), %[r2]\n\t"
        "movl    24(%[p]), %k[r3]\n\t"
        "movl    28(%[p]), %k[t0]\n\t"
        "shlq    $32, %[t0]\n\t"
        "movq    48(%[p]), %[r4]\n\t"
        "addq    %[t0], %[r1]\n\t"
        "adcq    32(%[p]), %[r2]\n\t"
        "adcq    40(%[p]), %[r3]\n\t"
        "adcq    $0, %[r4]\n\t"
        "movl    52(%[p]), %k[t0]\n\t"
        "subq    28(%[p]), %[r0]\n\t"
        "sbbq    36(%[p]), %[r1]\n\t"
        "sbbq    44(%[p]), %[r2]\n\t"
        "sbbq    %[t0], %[r3]\n\t"
        "sbbq    $0, %[r4]\n\t"
        /* Step 2: c1 = (r4:r3) >> 32 into (t1:t0), r_lo = (r3[31:0]:r2:r1:r0) */
        "movq    %[r3], %[t0]\n\t"
        "shrdq   $32, %[r4], %[t0]\n\t"
        "movq    %[r4], %[t1]\n\t"
        "shrq    $32, %[t1]\n\t"
        "movl    %k[r3], %k[r3]\n\t"
        "movq    %[t0], %[t2]\n\t"
        "shlq    $32, %[t2]\n\t"
        "movq    %[t0], %[t3]\n\t"
        "shrdq   $32, %[t1], %[t3]\n\t"
        "addq    %[t2], %[r1]\n\t"
        "adcq    %[t3], %[r2]\n\t"
        "adcq    $0, %[r3]\n\t"
        "subq    %[t0], %[r0]\n\t"
        "sbbq    %[t1], %[r1]\n\t"
        "sbbq    $0, %[r2]\n\t"
        "sbbq    $0, %[r3]\n\t"
        /* Step 3: c2 = r3 >> 32 (0 or 1); r3 = r2_lo + (c2 << 96) - c2 */
        "movq    %[r3], %[t0]\n\t"
        "shrq    $32, %[t0]\n\t"
        "movl    %k[r3], %k[r3]\n\t"
        "movq    %[t0], %[t1]\n\t"
        "shlq    $32, %[t1]\n\t"
        "addq    %[t1], %[r1]\n\t"
        "adcq    $0, %[r2]\n\t"
        "adcq    $0, %[r3]\n\t"
        "subq    %[t0], %[r0]\n\t"
        "sbbq    $0, %[r1]\n\t"
        "sbbq    $0, %[r2]\n\t"
        "sbbq    $0, %[r3]\n\t"
        /* Step 4: conditional subtract p224 */
        "movabsq $0xFFFFFFFF00000000, %[t2]\n\t"
        "movl    $0xFFFFFFFF, %k[t3]\n\t"
        "movq    %[r0], %[t0]\n\t"
        "movq    %[r1], %[t1]\n\t"
        "movq    %[r2], %[r4]\n\t"
        "subq    $1, %[t0]\n\t"
        "sbbq    %[t2], %[t1]\n\t"
        "sbbq    $-1, %[r4]\n\t"
        "movq    %[r3], %[t2]\n\t"
        "sbbq    %[t3], %[t2]\n\t"
        "cmovncq %[t0], %[r0]\n\t"
        "cmovncq %[t1], %[r1]\n\t"
        "cmovncq %[r4], %[r2]\n\t"
        "cmovncq %[t2], %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3), [r4] "=&r"(r4),
          [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3)
        : [p] "r"(product), "m"(*(const uint64_t (*)[7])product)
        : "cc", "memory"
    );
    result[0] = r0; result[1] = r1; result[2] = r2; result[3] = r3;
}
#define asm_mmod_fast_secp224r1 1
#endif /* uECC_SUPPORTS_secp224r1 */

/* ============================================================================
   secp384r1 pure-asm 64-bit constant-time fast reduction
   ============================================================================ */

#if uECC_SUPPORTS_secp384r1
uECC_MAYBE_UNUSED
static void vli_mmod_fast_secp384r1(uECC_word_t *result, uECC_word_t *product) {
    uint64_t r0, r1, r2, r3, r4, r5, u0, u1, u2, t0, t1;
    __asm__ volatile (
        "movq   0(%[p]), %[r0]\n\t"
        "movq   8(%[p]), %[r1]\n\t"
        "movq   16(%[p]), %[r2]\n\t"
        "movq   24(%[p]), %[r3]\n\t"
        "movq   32(%[p]), %[r4]\n\t"
        "movq   40(%[p]), %[r5]\n\t"
        "movq   80(%[p]), %[u0]\n\t"
        "movq   88(%[p]), %[u1]\n\t"
        "xorl   %k[u2], %k[u2]\n\t"
        "addq   48(%[p]), %[r0]\n\t"
        "adcq   56(%[p]), %[r1]\n\t"
        "adcq   64(%[p]), %[r2]\n\t"
        "adcq   72(%[p]), %[r3]\n\t"
        "adcq   80(%[p]), %[r4]\n\t"
        "adcq   88(%[p]), %[r5]\n\t"
        "adcq   $0, %[u0]\n\t"
        "adcq   $0, %[u1]\n\t"
        "adcq   $0, %[u2]\n\t"
        "addq   48(%[p]), %[r2]\n\t"
        "adcq   56(%[p]), %[r3]\n\t"
        "adcq   64(%[p]), %[r4]\n\t"
        "adcq   72(%[p]), %[r5]\n\t"
        "adcq   $0, %[u0]\n\t"
        "adcq   $0, %[u1]\n\t"
        "adcq   $0, %[u2]\n\t"
        "movl   48(%[p]), %k[t0]\n\t"
        "shlq   $32, %[t0]\n\t"
        "movl   92(%[p]), %k[t1]\n\t"
        "addq   %[t0], %[r1]\n\t"
        "adcq   52(%[p]), %[r2]\n\t"
        "adcq   60(%[p]), %[r3]\n\t"
        "adcq   68(%[p]), %[r4]\n\t"
        "adcq   76(%[p]), %[r5]\n\t"
        "adcq   84(%[p]), %[u0]\n\t"
        "adcq   %[t1], %[u1]\n\t"
        "adcq   $0, %[u2]\n\t"
        "subq   %[t0], %[r0]\n\t"
        "sbbq   52(%[p]), %[r1]\n\t"
        "sbbq   60(%[p]), %[r2]\n\t"
        "sbbq   68(%[p]), %[r3]\n\t"
        "sbbq   76(%[p]), %[r4]\n\t"
        "sbbq   84(%[p]), %[r5]\n\t"
        "sbbq   %[t1], %[u0]\n\t"
        "sbbq   $0, %[u1]\n\t"
        "sbbq   $0, %[u2]\n\t"
        "xorl   %k[t0], %k[t0]\n\t"
        "addq   %[u0], %[r0]\n\t"
        "adcq   %[u1], %[r1]\n\t"
        "adcq   %[u2], %[r2]\n\t"
        "adcq   $0, %[r3]\n\t"
        "adcq   $0, %[r4]\n\t"
        "adcq   $0, %[r5]\n\t"
        "adcq   $0, %[t0]\n\t"
        "addq   %[u0], %[r2]\n\t"
        "adcq   %[u1], %[r3]\n\t"
        "adcq   %[u2], %[r4]\n\t"
        "adcq   $0, %[r5]\n\t"
        "adcq   $0, %[t0]\n\t"
        "shldq  $32, %[u1], %[u2]\n\t"
        "shldq  $32, %[u0], %[u1]\n\t"
        "shlq   $32, %[u0]\n\t"
        "addq   %[u0], %[r1]\n\t"
        "adcq   %[u1], %[r2]\n\t"
        "adcq   %[u2], %[r3]\n\t"
        "adcq   $0, %[r4]\n\t"
        "adcq   $0, %[r5]\n\t"
        "adcq   $0, %[t0]\n\t"
        "subq   %[u0], %[r0]\n\t"
        "sbbq   %[u1], %[r1]\n\t"
        "sbbq   %[u2], %[r2]\n\t"
        "sbbq   $0, %[r3]\n\t"
        "sbbq   $0, %[r4]\n\t"
        "sbbq   $0, %[r5]\n\t"
        "sbbq   $0, %[t0]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2),
          [r3] "=&r"(r3), [r4] "=&r"(r4), [r5] "=&r"(r5),
          [u0] "=&r"(u0), [u1] "=&r"(u1), [u2] "=&r"(u2),
          [t0] "=&r"(t0), [t1] "=&r"(t1)
        : [p] "r"(product)
        : "cc", "memory"
    );
    {
        uint64_t a0, a1, a2, a3, a4, a5;
        __asm__ volatile (
            "movabsq $0xFFFFFFFF00000001, %[a0]\n\t"
            "addq    %[r0], %[a0]\n\t"
            "movl    $0xFFFFFFFF, %k[a1]\n\t"
            "adcq    %[r1], %[a1]\n\t"
            "movq    %[r2], %[a2]\n\t"
            "adcq    $1, %[a2]\n\t"
            "movq    %[r3], %[a3]\n\t"
            "adcq    $0, %[a3]\n\t"
            "movq    %[r4], %[a4]\n\t"
            "adcq    $0, %[a4]\n\t"
            "movq    %[r5], %[a5]\n\t"
            "adcq    $0, %[a5]\n\t"
            "adcq    $0, %[t0]\n\t"
            "testq   %[t0], %[t0]\n\t"
            "cmovnzq %[a0], %[r0]\n\t"
            "cmovnzq %[a1], %[r1]\n\t"
            "cmovnzq %[a2], %[r2]\n\t"
            "cmovnzq %[a3], %[r3]\n\t"
            "cmovnzq %[a4], %[r4]\n\t"
            "cmovnzq %[a5], %[r5]\n\t"
            : [r0] "+&r"(r0), [r1] "+&r"(r1), [r2] "+&r"(r2),
              [r3] "+&r"(r3), [r4] "+&r"(r4), [r5] "+&r"(r5),
              [t0] "+&r"(t0),
              [a0] "=&r"(a0), [a1] "=&r"(a1), [a2] "=&r"(a2),
              [a3] "=&r"(a3), [a4] "=&r"(a4), [a5] "=&r"(a5)
            :
            : "cc"
        );
    }
    result[0] = r0; result[1] = r1; result[2] = r2;
    result[3] = r3; result[4] = r4; result[5] = r5;
}
#define asm_mmod_fast_secp384r1 1
#endif /* uECC_SUPPORTS_secp384r1 */

#ifdef X64_MUL4_TO_REGS_ADX
    #undef X64_MUL4_TO_REGS_ADX
#endif
#ifdef X64_SQR4_TO_REGS_ADX
    #undef X64_SQR4_TO_REGS_ADX
#endif
#ifdef X64_MUL4_TO_XMM0_REGS_BASE
    #undef X64_MUL4_TO_XMM0_REGS_BASE
#endif
#ifdef X64_SQR4_TO_REGS_BASE
    #undef X64_SQR4_TO_REGS_BASE
#endif

#include "asm_x64_simd.inc"
#include "asm_x64_p256.inc"

#endif /* _UECC_ASM_X64_H_ */
