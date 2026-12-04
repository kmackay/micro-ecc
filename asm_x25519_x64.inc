/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* x86-64 X25519 / Ed25519 (F_{2^255-19}) assembly & SIMD overrides:
   - Baseline mulq/addq/adcq AND BMI2+ADX (mulx/adcx/adox) fe25519_mul / fe25519_sq
     with static (-mbmi2 -madx) or one-time CPUID runtime dispatch (L2+)
   - Pure x86-64 asm fe25519_add, fe25519_sub, fe25519_addsub, fe25519_mul121665,
     and fe25519_mul9
   - AVX2 + SSE2 constant-time fe25519_cswap and fe25519_comb_select
   - Fused single-dispatch BMI2+ADX Montgomery ladder (L2+) and 4-way AVX-512 IFMA
     X25519 / Ed25519 engines (L5+, via asm_x25519_x64_ifma.inc). */

#ifndef _UECC_ASM_X25519_X64_H_
#define _UECC_ASM_X25519_X64_H_

/* Ensure SSE2/AVX2 fixed-stride point scanners (x64_ct_select_96b) are available
   even in Curve25519-only builds where asm_x64.inc is not included. */
#include "asm_x64_simd.inc"

/* ============================================================================
   fe25519_add / fe25519_sub / fe25519_addsub (constant-time mod 2^256 - 38)
   ============================================================================ */

uECC_MAYBE_UNUSED
static void fe25519_add(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t s0 = a[0], s1 = a[1], s2 = a[2], s3 = a[3];
    uint64_t c, k = 38u;
    __asm__ volatile (
        "addq   0(%[b]), %[s0]\n\t"
        "adcq   8(%[b]), %[s1]\n\t"
        "adcq   16(%[b]), %[s2]\n\t"
        "adcq   24(%[b]), %[s3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "addq   %[c], %[s0]\n\t"
        "adcq   $0, %[s1]\n\t"
        "adcq   $0, %[s2]\n\t"
        "adcq   $0, %[s3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "addq   %[c], %[s0]\n\t"
        : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2), [s3] "+&r"(s3), [c] "=&r"(c)
        : [b] "r"(b), [k] "r"(k)
        : "cc", "memory"
    );
    r[0] = s0; r[1] = s1; r[2] = s2; r[3] = s3;
}
#define asm_fe25519_add 1

uECC_MAYBE_UNUSED
static void fe25519_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t s0 = a[0], s1 = a[1], s2 = a[2], s3 = a[3];
    uint64_t c, k = 38u;
    __asm__ volatile (
        "subq   0(%[b]), %[s0]\n\t"
        "sbbq   8(%[b]), %[s1]\n\t"
        "sbbq   16(%[b]), %[s2]\n\t"
        "sbbq   24(%[b]), %[s3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "subq   %[c], %[s0]\n\t"
        "sbbq   $0, %[s1]\n\t"
        "sbbq   $0, %[s2]\n\t"
        "sbbq   $0, %[s3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "subq   %[c], %[s0]\n\t"
        : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2), [s3] "+&r"(s3), [c] "=&r"(c)
        : [b] "r"(b), [k] "r"(k)
        : "cc", "memory"
    );
    r[0] = s0; r[1] = s1; r[2] = s2; r[3] = s3;
}
#define asm_fe25519_sub 1

#if uECC_X25519_ASM_ADDSUB
uECC_MAYBE_UNUSED
static void fe25519_addsub(uint64_t *sum, uint64_t *diff,
                           const uint64_t *a, const uint64_t *b) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];
    uint64_t s0 = a0, s1 = a1, s2 = a2, s3 = a3;
    uint64_t c, k = 38u;
    __asm__ volatile (
        "addq   %[b0], %[s0]\n\t"
        "adcq   %[b1], %[s1]\n\t"
        "adcq   %[b2], %[s2]\n\t"
        "adcq   %[b3], %[s3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "addq   %[c], %[s0]\n\t"
        "adcq   $0, %[s1]\n\t"
        "adcq   $0, %[s2]\n\t"
        "adcq   $0, %[s3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "addq   %[c], %[s0]\n\t"
        : [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2), [s3] "+&r"(s3), [c] "=&r"(c)
        : [b0] "rm"(b0), [b1] "rm"(b1), [b2] "rm"(b2), [b3] "rm"(b3), [k] "r"(k)
        : "cc"
    );
    sum[0] = s0; sum[1] = s1; sum[2] = s2; sum[3] = s3;
    __asm__ volatile (
        "subq   %[b0], %[a0]\n\t"
        "sbbq   %[b1], %[a1]\n\t"
        "sbbq   %[b2], %[a2]\n\t"
        "sbbq   %[b3], %[a3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "subq   %[c], %[a0]\n\t"
        "sbbq   $0, %[a1]\n\t"
        "sbbq   $0, %[a2]\n\t"
        "sbbq   $0, %[a3]\n\t"
        "movl   $0, %k[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "subq   %[c], %[a0]\n\t"
        : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2), [a3] "+&r"(a3), [c] "=&r"(c)
        : [b0] "rm"(b0), [b1] "rm"(b1), [b2] "rm"(b2), [b3] "rm"(b3), [k] "r"(k)
        : "cc"
    );
    diff[0] = a0; diff[1] = a1; diff[2] = a2; diff[3] = a3;
}
#define asm_fe25519_addsub 1
#endif /* uECC_X25519_ASM_ADDSUB */

/* ============================================================================
   fe25519_mul / fe25519_sq: BMI2+ADX + Baseline x86-64 with runtime dispatch
   ============================================================================ */

#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_fe25519_mul_adx(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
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

        "movq   8(%[a]), %%rdx\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        "mulx   0(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t1]\n\t"
        "adox   %[hi], %[t2]\n\t"
        "mulx   8(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t2]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "mulx   16(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "adox   %[hi], %[t4]\n\t"
        "mulx   24(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t4]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[t5]\n\t"
        "adcx   %[lo], %[t5]\n\t"

        "movq   16(%[a]), %%rdx\n\t"
        "xorl   %k[t6], %k[t6]\n\t"
        "mulx   0(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t2]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "mulx   8(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "adox   %[hi], %[t4]\n\t"
        "mulx   16(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t4]\n\t"
        "adox   %[hi], %[t5]\n\t"
        "mulx   24(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t5]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[t6]\n\t"
        "adcx   %[lo], %[t6]\n\t"

        "movq   24(%[a]), %%rdx\n\t"
        "xorl   %k[t7], %k[t7]\n\t"
        "mulx   0(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "adox   %[hi], %[t4]\n\t"
        "mulx   8(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t4]\n\t"
        "adox   %[hi], %[t5]\n\t"
        "mulx   16(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t5]\n\t"
        "adox   %[hi], %[t6]\n\t"
        "mulx   24(%[b]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t6]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[t7]\n\t"
        "adcx   %[lo], %[t7]\n\t"

        /* Reduce mod 2^256 - 38 */
        "movl   $38, %%edx\n\t"
        "xorl   %k[lo], %k[lo]\n\t"
        "mulx   %[t4], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t0]\n\t"
        "adox   %[hi], %[t1]\n\t"
        "mulx   %[t5], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t1]\n\t"
        "adox   %[hi], %[t2]\n\t"
        "mulx   %[t6], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t2]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "mulx   %[t7], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[lo], %[hi]\n\t"
        "adcx   %[lo], %[hi]\n\t"

        "imulq  $38, %[hi], %[hi]\n\t"
        "addq   %[hi], %[t0]\n\t"
        "adcq   $0, %[t1]\n\t"
        "adcq   $0, %[t2]\n\t"
        "adcq   $0, %[t3]\n\t"
        "cmovcq %%rdx, %[lo]\n\t"
        "addq   %[lo], %[t0]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(a), [b] "r"(b)
        : "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3;
}

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_fe25519_sq_adx(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   8(%[a]), %[t1], %[t2]\n\t"
        "mulx   16(%[a]), %[lo], %[t3]\n\t"
        "addq   %[lo], %[t2]\n\t"
        "mulx   24(%[a]), %[lo], %[t4]\n\t"
        "adcq   %[lo], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"

        "movq   8(%[a]), %%rdx\n\t"
        "xorl   %k[t5], %k[t5]\n\t"
        "mulx   16(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "adox   %[hi], %[t4]\n\t"
        "mulx   24(%[a]), %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t4]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[hi], %[t5]\n\t"
        "adcx   %[lo], %[t5]\n\t"

        "movq   16(%[a]), %%rdx\n\t"
        "mulx   24(%[a]), %[lo], %[t6]\n\t"
        "addq   %[lo], %[t5]\n\t"
        "adcq   $0, %[t6]\n\t"

        "xorl   %k[t7], %k[t7]\n\t"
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

        "movq   24(%[a]), %%rdx\n\t"
        "mulx   %%rdx, %[lo], %[hi]\n\t"
        "adcx   %[t6], %[t6]\n\t"
        "adox   %[lo], %[t6]\n\t"
        "adcx   %[t7], %[t7]\n\t"
        "adox   %[hi], %[t7]\n\t"

        "movl   $38, %%edx\n\t"
        "xorl   %k[lo], %k[lo]\n\t"
        "mulx   %[t4], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t0]\n\t"
        "adox   %[hi], %[t1]\n\t"
        "mulx   %[t5], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t1]\n\t"
        "adox   %[hi], %[t2]\n\t"
        "mulx   %[t6], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t2]\n\t"
        "adox   %[hi], %[t3]\n\t"
        "mulx   %[t7], %[lo], %[hi]\n\t"
        "adcx   %[lo], %[t3]\n\t"
        "movl   $0, %k[lo]\n\t"
        "adox   %[lo], %[hi]\n\t"
        "adcx   %[lo], %[hi]\n\t"

        "imulq  $38, %[hi], %[hi]\n\t"
        "addq   %[hi], %[t0]\n\t"
        "adcq   $0, %[t1]\n\t"
        "adcq   $0, %[t2]\n\t"
        "adcq   $0, %[t3]\n\t"
        "cmovcq %%rdx, %[lo]\n\t"
        "addq   %[lo], %[t0]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [lo] "=&r"(lo), [hi] "=&r"(hi)
        : [a] "r"(a)
        : "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3;
}
#endif /* uECC_SQUARE_FUNC */
#endif /* uECC_X64_CAN_ADX */

#if !uECC_X64_STATIC_ADX
/* Baseline x86-64 mulq/addq/adcq fused F_{2^255-19} multiplication (zero stack spills,
   stores t0 temporarily in xmm0 during rows 1-3 so all 16 products stay in registers). */
uECC_MAYBE_UNUSED
static void x64_fe25519_mul_base(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "movq   %%rax, %%xmm0\n\t"
        "movq   %%rdx, %[t1]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t3]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t4]\n\t"

        "movq   8(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t5]\n\t"

        "movq   16(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t5]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t6]\n\t"

        "movq   24(%[a]), %%rax\n\t"
        "mulq   0(%[b])\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   8(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   16(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t5]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   24(%[b])\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t6]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t7]\n\t"

        /* Reduce mod 2^256 - 38: (c0, t1, t2, t3) += 38 * (t4, t5, t6, t7) */
        "movq   %%xmm0, %[c0]\n\t"
        "movl   $38, %k[c1]\n\t"
        "movq   %[t4], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %%rax, %[c0]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t4]\n\t"
        "movq   %[t5], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %[t4], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t5]\n\t"
        "movq   %[t6], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %[t5], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t6]\n\t"
        "movq   %[t7], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %[t6], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"

        "imulq  $38, %%rdx, %%rdx\n\t"
        "xorl   %%eax, %%eax\n\t"
        "addq   %%rdx, %[c0]\n\t"
        "adcq   $0, %[t1]\n\t"
        "adcq   $0, %[t2]\n\t"
        "adcq   $0, %[t3]\n\t"
        "cmovcq %[c1], %%rax\n\t"
        "addq   %%rax, %[c0]\n\t"
        : [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(a), [b] "r"(b)
        : "rax", "rdx", "xmm0", "cc", "memory"
    );
    r[0] = c0; r[1] = t1; r[2] = t2; r[3] = t3;
}

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED
static void x64_fe25519_sq_base(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   8(%[a])\n\t"
        "movq   %%rax, %[t1]\n\t"
        "movq   %%rdx, %[t2]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   16(%[a])\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t3]\n\t"
        "movq   0(%[a]), %%rax\n\t"
        "mulq   24(%[a])\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[t4]\n\t"

        "movq   8(%[a]), %%rax\n\t"
        "mulq   16(%[a])\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   %%rdx, %[t4]\n\t"
        "movl   $0, %k[t5]\n\t"
        "adcq   $0, %[t5]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   24(%[a])\n\t"
        "addq   %%rax, %[t4]\n\t"
        "adcq   %%rdx, %[t5]\n\t"
        "movl   $0, %k[t6]\n\t"
        "adcq   $0, %[t6]\n\t"

        "movq   16(%[a]), %%rax\n\t"
        "mulq   24(%[a])\n\t"
        "addq   %%rax, %[t5]\n\t"
        "adcq   %%rdx, %[t6]\n\t"

        "xorl   %k[t7], %k[t7]\n\t"
        "addq   %[t1], %[t1]\n\t"
        "adcq   %[t2], %[t2]\n\t"
        "adcq   %[t3], %[t3]\n\t"
        "adcq   %[t4], %[t4]\n\t"
        "adcq   %[t5], %[t5]\n\t"
        "adcq   %[t6], %[t6]\n\t"
        "adcq   $0, %[t7]\n\t"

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
        "movl   $0, %k[c0]\n\t"
        "adcq   $0, %[c0]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   %%rax\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t6]\n\t"
        "adcq   %%rdx, %[t7]\n\t"

        "movl   $38, %k[c1]\n\t"
        "movq   %[t4], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %%rax, %[t0]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   %[t5], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t1]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   %[t6], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t2]\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rdx, %[c0]\n\t"
        "movq   %[t7], %%rax\n\t"
        "mulq   %[c1]\n\t"
        "addq   %[c0], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "addq   %%rax, %[t3]\n\t"
        "adcq   $0, %%rdx\n\t"

        "imulq  $38, %%rdx, %%rdx\n\t"
        "xorl   %%eax, %%eax\n\t"
        "addq   %%rdx, %[t0]\n\t"
        "adcq   $0, %[t1]\n\t"
        "adcq   $0, %[t2]\n\t"
        "adcq   $0, %[t3]\n\t"
        "cmovcq %[c1], %%rax\n\t"
        "addq   %%rax, %[t0]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(a)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3;
}
#endif /* uECC_SQUARE_FUNC */
#endif /* !uECC_X64_STATIC_ADX */

uECC_MAYBE_UNUSED
static void fe25519_mul(uint64_t *r, const uint64_t *a, const uint64_t *b) {
#if uECC_X64_STATIC_ADX
    x64_fe25519_mul_adx(r, a, b);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_fe25519_mul_adx(r, a, b); }
    else { x64_fe25519_mul_base(r, a, b); }
#else
    x64_fe25519_mul_base(r, a, b);
#endif
}
#define asm_fe25519_mul 1

#if uECC_SQUARE_FUNC
uECC_MAYBE_UNUSED
static void fe25519_sq(uint64_t *r, const uint64_t *a) {
#if uECC_X64_STATIC_ADX
    x64_fe25519_sq_adx(r, a);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_fe25519_sq_adx(r, a); }
    else { x64_fe25519_sq_base(r, a); }
#else
    x64_fe25519_sq_base(r, a);
#endif
}
#define asm_fe25519_sq 1
#else
uECC_MAYBE_UNUSED
static void fe25519_sq(uint64_t *r, const uint64_t *a) {
    fe25519_mul(r, a, a);
}
#define asm_fe25519_sq 1
#endif /* uECC_SQUARE_FUNC */

/* ============================================================================
   fe25519_mul121665 / fe25519_mul9 (single 64-bit mulq chain + *38 fold)
   ============================================================================ */

#if uECC_SUPPORTS_x25519
uECC_MAYBE_UNUSED
static void x64_fe25519_mul_small(uint64_t *r, const uint64_t *a, uint64_t k) {
    uint64_t r0, r1, r2, r3, c;
    __asm__ volatile (
        "movq   0(%[a]), %%rax\n\t"
        "mulq   %[k]\n\t"
        "movq   %%rax, %[r0]\n\t"
        "movq   %%rdx, %[c]\n\t"
        "movq   8(%[a]), %%rax\n\t"
        "mulq   %[k]\n\t"
        "addq   %[c], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rax, %[r1]\n\t"
        "movq   %%rdx, %[c]\n\t"
        "movq   16(%[a]), %%rax\n\t"
        "mulq   %[k]\n\t"
        "addq   %[c], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rax, %[r2]\n\t"
        "movq   %%rdx, %[c]\n\t"
        "movq   24(%[a]), %%rax\n\t"
        "mulq   %[k]\n\t"
        "addq   %[c], %%rax\n\t"
        "adcq   $0, %%rdx\n\t"
        "movq   %%rax, %[r3]\n\t"
        "imulq  $38, %%rdx, %%rdx\n\t"
        "xorl   %%eax, %%eax\n\t"
        "movl   $38, %k[c]\n\t"
        "addq   %%rdx, %[r0]\n\t"
        "adcq   $0, %[r1]\n\t"
        "adcq   $0, %[r2]\n\t"
        "adcq   $0, %[r3]\n\t"
        "cmovcq %[c], %%rax\n\t"
        "addq   %%rax, %[r0]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3), [c] "=&r"(c)
        : [a] "r"(a), [k] "r"(k)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_MAYBE_UNUSED
static void fe25519_mul121665(uint64_t *r, const uint64_t *a) {
    x64_fe25519_mul_small(r, a, 121665ull);
}
#define asm_fe25519_mul121665 1

#if !uECC_X25519_COMB
uECC_MAYBE_UNUSED
static void fe25519_mul9(uint64_t *r, const uint64_t *a) {
    x64_fe25519_mul_small(r, a, 9ull);
}
#define asm_fe25519_mul9 1
#endif
#endif /* uECC_SUPPORTS_x25519 */

/* ============================================================================
   SIMD constant-time fe25519_cswap & fe25519_comb_select (AVX2 + SSE2)
   ============================================================================ */

uECC_MAYBE_UNUSED
static void fe25519_cswap(uint64_t *a, uint64_t *b, uint64_t swap) {
    uint64_t sw = swap;
    uint64_t mask;
    uECC_BARRIER_R(sw);
    mask = (uint64_t)0 - sw;
    uECC_BARRIER_G(mask);
#if uECC_X64_STATIC_AVX2
    x64_cswap_32b_avx2(a, b, mask);
#elif uECC_X64_CAN_AVX2
    if (uECC_X64_HAS_AVX2()) {
        x64_cswap_32b_avx2(a, b, mask);
        return;
    }
    __asm__ volatile (
        "movq       %[m], %%xmm0\n\t"
        "punpcklqdq %%xmm0, %%xmm0\n\t"
        "movdqu     0(%[pa]), %%xmm1\n\t"
        "movdqu     0(%[pb]), %%xmm2\n\t"
        "movdqa     %%xmm1, %%xmm3\n\t"
        "pxor       %%xmm2, %%xmm3\n\t"
        "pand       %%xmm0, %%xmm3\n\t"
        "pxor       %%xmm3, %%xmm1\n\t"
        "pxor       %%xmm3, %%xmm2\n\t"
        "movdqu     %%xmm1, 0(%[pa])\n\t"
        "movdqu     %%xmm2, 0(%[pb])\n\t"
        "movdqu     16(%[pa]), %%xmm1\n\t"
        "movdqu     16(%[pb]), %%xmm2\n\t"
        "movdqa     %%xmm1, %%xmm3\n\t"
        "pxor       %%xmm2, %%xmm3\n\t"
        "pand       %%xmm0, %%xmm3\n\t"
        "pxor       %%xmm3, %%xmm1\n\t"
        "pxor       %%xmm3, %%xmm2\n\t"
        "movdqu     %%xmm1, 16(%[pa])\n\t"
        "movdqu     %%xmm2, 16(%[pb])\n\t"
        :
        : [pa] "r"(a), [pb] "r"(b), [m] "r"(mask)
        : "xmm0", "xmm1", "xmm2", "xmm3", "memory"
    );
#else
    __asm__ volatile (
        "movq       %[m], %%xmm0\n\t"
        "punpcklqdq %%xmm0, %%xmm0\n\t"
        "movdqu     0(%[pa]), %%xmm1\n\t"
        "movdqu     0(%[pb]), %%xmm2\n\t"
        "movdqa     %%xmm1, %%xmm3\n\t"
        "pxor       %%xmm2, %%xmm3\n\t"
        "pand       %%xmm0, %%xmm3\n\t"
        "pxor       %%xmm3, %%xmm1\n\t"
        "pxor       %%xmm3, %%xmm2\n\t"
        "movdqu     %%xmm1, 0(%[pa])\n\t"
        "movdqu     %%xmm2, 0(%[pb])\n\t"
        "movdqu     16(%[pa]), %%xmm1\n\t"
        "movdqu     16(%[pb]), %%xmm2\n\t"
        "movdqa     %%xmm1, %%xmm3\n\t"
        "pxor       %%xmm2, %%xmm3\n\t"
        "pand       %%xmm0, %%xmm3\n\t"
        "pxor       %%xmm3, %%xmm1\n\t"
        "pxor       %%xmm3, %%xmm2\n\t"
        "movdqu     %%xmm1, 16(%[pa])\n\t"
        "movdqu     %%xmm2, 16(%[pb])\n\t"
        :
        : [pa] "r"(a), [pb] "r"(b), [m] "r"(mask)
        : "xmm0", "xmm1", "xmm2", "xmm3", "memory"
    );
#endif
}
#define asm_fe25519_cswap 1

#if uECC_X25519_COMB && !uECC_X64_DESKTOP_TABLES
uECC_MAYBE_UNUSED
static void fe25519_comb_select(uint64_t *niels_out,
                                uint64_t *tmp,
                                const uint64_t *tbl,
                                uint8_t idx,
                                uint8_t neg) {
    uint64_t bn = (uint64_t)neg;
    uint64_t nmask;
    uint64_t zero[4];
    zero[0] = 0; zero[1] = 0; zero[2] = 0; zero[3] = 0;
    unsigned j;
    uECC_BARRIER_R(bn);
    nmask = (uint64_t)0 - bn;
    x64_ct_select_96b(niels_out, tbl, (uint64_t)idx, (uint64_t)uECC_X25519_COMB_PTS);
    fe25519_cswap(niels_out, niels_out + 4, (uint64_t)neg);
    fe25519_sub(tmp, zero, niels_out + 8);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < 4u; ++j) {
        niels_out[8u + j] ^= (niels_out[8u + j] ^ tmp[j]) & nmask;
    }
}
#define asm_fe25519_comb_select 1
#endif /* uECC_X25519_COMB */

/* ============================================================================
   Fused single-dispatch BMI2+ADX X25519 Montgomery ladder (non-IFMA L2+ CPUs)
   ============================================================================ */

#if uECC_SUPPORTS_x25519 && uECC_X64_CAN_ADX && (uECC_OPTIMIZATION_LEVEL >= 2)
#if uECC_X25519_ASM_ADDSUB
    #define X64_FE_ADDSUB(s, d, a, b) fe25519_addsub((s), (d), (a), (b))
#else
    #define X64_FE_ADDSUB(s, d, a, b) do { \
        uint64_t _ta[4]={(a)[0],(a)[1],(a)[2],(a)[3]}; \
        uint64_t _tb[4]={(b)[0],(b)[1],(b)[2],(b)[3]}; \
        fe25519_add((s), _ta, _tb); fe25519_sub((d), _ta, _tb); \
    } while (0)
#endif
#if uECC_SQUARE_FUNC
    #define X64_FE_SQ_ADX(r, a) x64_fe25519_sq_adx((r), (a))
#else
    #define X64_FE_SQ_ADX(r, a) x64_fe25519_mul_adx((r), (a), (a))
#endif

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_x25519_ladder_adx(uint64_t x2[4],
                                  uint64_t z2[4],
                                  const uint64_t x1[4],
                                  const uint64_t z3_init[4],
                                  const uint8_t k[32],
                                  int base_is_9) {
    uint64_t x3[4], z3[4], tmp0[4], tmp1[4];
    uint64_t swap = 0;
    int t, i;
    (void)base_is_9;

    for (i = 0; i < 4; ++i) {
        z3[i] = z3_init[i];
        x2[i] = z3_init[i];
        z2[i] = 0;
    }
    x64_fe25519_mul_adx(x3, x1, z3);

    for (t = 254; t >= 0; --t) {
        uint64_t kt = (uint64_t)(((unsigned)k[t >> 3] >> (unsigned)(t & 7)) & 1u);
        uint64_t sw, mask;
        swap ^= kt;
        sw = swap;
        uECC_BARRIER_R(sw);
        mask = (uint64_t)0 - sw;
        uECC_BARRIER_G(mask);
        for (i = 0; i < 4; ++i) {
            uint64_t dx = (x2[i] ^ x3[i]) & mask;
            uint64_t dz = (z2[i] ^ z3[i]) & mask;
            x2[i] ^= dx; x3[i] ^= dx;
            z2[i] ^= dz; z3[i] ^= dz;
        }
        swap = kt;

        X64_FE_ADDSUB(tmp0, tmp1, x2, z2);
        X64_FE_ADDSUB(x2, z2, x3, z3);
        x64_fe25519_mul_adx(z3, z2, tmp0);
        x64_fe25519_mul_adx(x3, x2, tmp1);
        X64_FE_SQ_ADX(x2, tmp0);
        X64_FE_SQ_ADX(z2, tmp1);
        X64_FE_ADDSUB(tmp0, tmp1, z3, x3);
        X64_FE_SQ_ADX(x3, tmp0);
        X64_FE_SQ_ADX(tmp0, tmp1);
#if !uECC_X25519_COMB
        if (base_is_9) {
            x64_fe25519_mul_small(z3, tmp0, 9ull);
        } else
#endif
        {
            x64_fe25519_mul_adx(z3, tmp0, x1);
        }
        fe25519_sub(tmp0, x2, z2);
        x64_fe25519_mul_small(tmp1, tmp0, 121665ull);
        fe25519_add(tmp1, tmp1, x2);
        x64_fe25519_mul_adx(x2, x2, z2);
        x64_fe25519_mul_adx(z2, tmp0, tmp1);
    }

    {
        uint64_t sw = swap, mask;
        uECC_BARRIER_R(sw);
        mask = (uint64_t)0 - sw;
        uECC_BARRIER_G(mask);
        for (i = 0; i < 4; ++i) {
            uint64_t dx = (x2[i] ^ x3[i]) & mask;
            uint64_t dz = (z2[i] ^ z3[i]) & mask;
            x2[i] ^= dx; x3[i] ^= dx;
            z2[i] ^= dz; z3[i] ^= dz;
        }
    }
}
#undef X64_FE_SQ_ADX
#undef X64_FE_ADDSUB
#define asm_x25519_x64_ladder_adx 1
#endif

#include "asm_x25519_x64_ifma.inc"

#endif /* _UECC_ASM_X25519_X64_H_ */
