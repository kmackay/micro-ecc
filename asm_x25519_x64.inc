/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* x86-64 X25519 (F_{2^255-19}) assembly overrides:
   - BMI2+ADX (mulx/adcx/adox) fe25519_mul and fe25519_sq when uECC_X25519_X64_ADX != 0
   - Fused single-load fe25519_addsub when uECC_X25519_ASM_ADDSUB != 0
   Included by x25519.inc when uECC_X25519_X64_ASM != 0. */

#ifndef _UECC_ASM_X25519_X64_H_
#define _UECC_ASM_X25519_X64_H_

#if uECC_X25519_X64_ADX

/* Constant-time F_{2^255-19} multiplication using BMI2+ADX dual carry chains
   (mulx/adcx/adox) with inline *38 reduction modulo 2^256 - 38.
   Alias-safe for any combination of r, a, b (r is written only after all reads). */
uECC_NOINLINE static void fe25519_mul(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        /* Row 0: a[0] * b[0..3] -> t0..t4 */
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   0(%[b]), %[t0], %[t1]\n\t"
        "mulx   8(%[b]), %[lo], %[t2]\n\t"
        "addq   %[lo], %[t1]\n\t"
        "mulx   16(%[b]), %[lo], %[t3]\n\t"
        "adcq   %[lo], %[t2]\n\t"
        "mulx   24(%[b]), %[lo], %[t4]\n\t"
        "adcq   %[lo], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"

        /* Row 1: += a[1] * b[0..3] -> t1..t5 */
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

        /* Row 2: += a[2] * b[0..3] -> t2..t6 */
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

        /* Row 3: += a[3] * b[0..3] -> t3..t7 */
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

        /* Reduce mod 2^256 - 38: (t0..t3) += 38 * (t4..t7) */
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

        /* Fold top carry hi (<= 38): hi * 38 <= 1444; lo is already 0, rdx is 38. */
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
#define asm_fe25519_mul 1

#if uECC_SQUARE_FUNC
/* Constant-time F_{2^255-19} squaring using BMI2+ADX (mulx/adcx/adox):
   6 off-diagonal products, fused doubling (adcx) + diagonal squares (adox),
   and inline *38 reduction modulo 2^256 - 38. Alias-safe for r == a. */
uECC_NOINLINE static void fe25519_sq(uint64_t *r, const uint64_t *a) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, lo, hi;
    __asm__ volatile (
        /* Off-diagonals: a[0] * a[1..3] -> t1..t4 */
        "movq   0(%[a]), %%rdx\n\t"
        "mulx   8(%[a]), %[t1], %[t2]\n\t"
        "mulx   16(%[a]), %[lo], %[t3]\n\t"
        "addq   %[lo], %[t2]\n\t"
        "mulx   24(%[a]), %[lo], %[t4]\n\t"
        "adcq   %[lo], %[t3]\n\t"
        "adcq   $0, %[t4]\n\t"

        /* a[1] * a[2..3] -> add to t3..t4, produce t5 */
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

        /* a[2] * a[3] -> add to t5, produce t6 */
        "movq   16(%[a]), %%rdx\n\t"
        "mulx   24(%[a]), %[lo], %[t6]\n\t"
        "addq   %[lo], %[t5]\n\t"
        "adcq   $0, %[t6]\n\t"

        /* Fused 2 * off_diag (adcx chain) + diagonal squares a[i]^2 (adox chain) */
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

        /* Reduce mod 2^256 - 38: (t0..t3) += 38 * (t4..t7) */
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

        /* Fold top carry hi (<= 38): hi * 38 <= 1444; lo is already 0, rdx is 38. */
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
#define asm_fe25519_sq 1
#endif /* uECC_SQUARE_FUNC */

#endif /* uECC_X25519_X64_ADX */

#if uECC_X25519_ASM_ADDSUB
/* Fused sum = a + b, diff = a - b mod (2^256 - 38), loading a[0..3] and b[0..3] once.
   Works on both baseline x86-64 and BMI2+ADX; low per-block register pressure keeps
   zero/minimal callee-saved spills across GCC and Clang. */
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

#endif /* _UECC_ASM_X25519_X64_H_ */
