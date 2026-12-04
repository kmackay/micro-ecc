/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Specialized x86-64 Jacobian point doubling and mixed addition for secp256r1,
   secp256k1, secp384r1, and Brainpool (P-256 / P-384, including Modified Jacobian
   (X, Y, Z, a*Z^4) for consecutive doublings).

   Dispatches once per point operation (or doubling chain) between BMI2+ADX and
   baseline x86-64 kernels so every field multiply/square and constant-modulus
   add/sub/double/half stays inside a single target-attributed function with zero
   per-operation CPUID branches and zero multi-curve word-count switches.

   All functions are strictly constant-time (zero secret-dependent branches or
   memory accesses). */

#ifndef _UECC_ASM_X64_P256_H_
#define _UECC_ASM_X64_P256_H_

#if uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2)

/* Constant-time all-ones mask iff v == 0. */
uECC_INLINE uECC_MAYBE_UNUSED uint64_t x64_pt_is_zero_mask(uint64_t v) {
    uint64_t mask = (uint64_t)(ct_is_nonzero_bit(v) - (uint64_t)1u);
    uECC_BARRIER_R(mask);
    return mask;
}

/* ============================================================================
   secp256r1 (Montgomery domain): immediate-modulus add/sub/double/half +
   fused double_jacobian & jacobian_madd
   ============================================================================ */

#if uECC_USE_P256_MONT

/* p256 = {0xFFFFFFFFFFFFFFFF, 0x00000000FFFFFFFF, 0, 0xFFFFFFFF00000001}
   2^256 - p256 = {1, 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF, 0x00000000FFFFFFFE} */
uECC_INLINE void x64_p256_modAdd(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t r0, r1, r2, r3, d0, d1, d2, d3, c, t0;
    __asm__ volatile (
        "movq    0(%[a]), %[r0]\n\t"
        "addq    0(%[b]), %[r0]\n\t"
        "movq    8(%[a]), %[r1]\n\t"
        "adcq    8(%[b]), %[r1]\n\t"
        "movq    16(%[a]), %[r2]\n\t"
        "adcq    16(%[b]), %[r2]\n\t"
        "movq    24(%[a]), %[r3]\n\t"
        "adcq    24(%[b]), %[r3]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "movq    %[r0], %[d0]\n\t"
        "movq    %[r1], %[d1]\n\t"
        "movq    %[r2], %[d2]\n\t"
        "movq    %[r3], %[d3]\n\t"
        "movabsq $0xFFFFFFFF00000000, %[t0]\n\t"
        "addq    $1, %[d0]\n\t"
        "adcq    %[t0], %[d1]\n\t"
        "movl    $0xFFFFFFFE, %k[t0]\n\t"
        "adcq    $-1, %[d2]\n\t"
        "adcq    %[t0], %[d3]\n\t"
        "adcq    $0, %[c]\n\t"
        "testq   %[c], %[c]\n\t"
        "cmovnzq %[d0], %[r0]\n\t"
        "cmovnzq %[d1], %[r1]\n\t"
        "cmovnzq %[d2], %[r2]\n\t"
        "cmovnzq %[d3], %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c), [t0] "=&r"(t0)
        : [a] "r"(a), [b] "r"(b)
        : "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_INLINE void x64_p256_modDouble(uint64_t *r, const uint64_t *a) {
    uint64_t r0, r1, r2, r3, d0, d1, d2, d3, c, t0, t1;
    __asm__ volatile (
        "movq    0(%[a]), %[r0]\n\t"
        "movq    8(%[a]), %[r1]\n\t"
        "movq    16(%[a]), %[r2]\n\t"
        "movq    24(%[a]), %[r3]\n\t"
        "addq    %[r0], %[r0]\n\t"
        "adcq    %[r1], %[r1]\n\t"
        "adcq    %[r2], %[r2]\n\t"
        "adcq    %[r3], %[r3]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "movq    %[r0], %[d0]\n\t"
        "movq    %[r1], %[d1]\n\t"
        "movq    %[r2], %[d2]\n\t"
        "movq    %[r3], %[d3]\n\t"
        "movabsq $0xFFFFFFFF00000000, %[t0]\n\t"
        "movl    $0xFFFFFFFE, %k[t1]\n\t"
        "addq    $1, %[d0]\n\t"
        "adcq    %[t0], %[d1]\n\t"
        "adcq    $-1, %[d2]\n\t"
        "adcq    %[t1], %[d3]\n\t"
        "adcq    $0, %[c]\n\t"
        "testq   %[c], %[c]\n\t"
        "cmovnzq %[d0], %[r0]\n\t"
        "cmovnzq %[d1], %[r1]\n\t"
        "cmovnzq %[d2], %[r2]\n\t"
        "cmovnzq %[d3], %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c), [t0] "=&r"(t0), [t1] "=&r"(t1)
        : [a] "r"(a)
        : "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_INLINE void x64_p256_modSub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t r0, r1, r2, r3, d0, d1, d2, d3, c, t0;
    __asm__ volatile (
        "movq    0(%[a]), %[r0]\n\t"
        "subq    0(%[b]), %[r0]\n\t"
        "movq    8(%[a]), %[r1]\n\t"
        "sbbq    8(%[b]), %[r1]\n\t"
        "movq    16(%[a]), %[r2]\n\t"
        "sbbq    16(%[b]), %[r2]\n\t"
        "movq    24(%[a]), %[r3]\n\t"
        "sbbq    24(%[b]), %[r3]\n\t"
        "sbbq    %[c], %[c]\n\t"
        "movq    %[r0], %[d0]\n\t"
        "movq    %[r1], %[d1]\n\t"
        "movq    %[r2], %[d2]\n\t"
        "movq    %[r3], %[d3]\n\t"
        "movabsq $0xFFFFFFFF00000000, %[t0]\n\t"
        "subq    $1, %[d0]\n\t"
        "sbbq    %[t0], %[d1]\n\t"
        "movl    $0xFFFFFFFE, %k[t0]\n\t"
        "sbbq    $-1, %[d2]\n\t"
        "sbbq    %[t0], %[d3]\n\t"
        "testq   %[c], %[c]\n\t"
        "cmovnzq %[d0], %[r0]\n\t"
        "cmovnzq %[d1], %[r1]\n\t"
        "cmovnzq %[d2], %[r2]\n\t"
        "cmovnzq %[d3], %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c), [t0] "=&r"(t0)
        : [a] "r"(a), [b] "r"(b)
        : "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_INLINE void x64_p256_modHalf(uint64_t *a) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t d0, d1, d2, d3, c, t0, t1;
    __asm__ volatile (
        "movq    %[a0], %[d0]\n\t"
        "movq    %[a1], %[d1]\n\t"
        "movq    %[a2], %[d2]\n\t"
        "movq    %[a3], %[d3]\n\t"
        "movl    $0xFFFFFFFF, %k[t0]\n\t"
        "movabsq $0xFFFFFFFF00000001, %[t1]\n\t"
        "addq    $-1, %[d0]\n\t"
        "adcq    %[t0], %[d1]\n\t"
        "adcq    $0, %[d2]\n\t"
        "adcq    %[t1], %[d3]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "xorl    %k[t0], %k[t0]\n\t"
        "testq   $1, %[a0]\n\t"
        "cmovnzq %[d0], %[a0]\n\t"
        "cmovnzq %[d1], %[a1]\n\t"
        "cmovnzq %[d2], %[a2]\n\t"
        "cmovnzq %[d3], %[a3]\n\t"
        "cmovzq  %[t0], %[c]\n\t"
        "shrdq   $1, %[a1], %[a0]\n\t"
        "shrdq   $1, %[a2], %[a1]\n\t"
        "shrdq   $1, %[a3], %[a2]\n\t"
        "shrdq   $1, %[c],  %[a3]\n\t"
        : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2), [a3] "+&r"(a3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c), [t0] "=&r"(t0), [t1] "=&r"(t1)
        :
        : "cc"
    );
    a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3;
}

#define X64_P256_DBL_BODY(MUL, SQR) do { \
    uint64_t t4[4], t5[4]; \
    SQR(t4, Z1);                     /* t4 = z1^2 */ \
    x64_p256_modAdd(t5, X1, t4);     /* t5 = x1 + z1^2 */ \
    x64_p256_modSub(t4, X1, t4);     /* t4 = x1 - z1^2 */ \
    MUL(t5, t5, t4);                 /* t5 = x1^2 - z1^4 */ \
    x64_p256_modDouble(t4, t5);      /* t4 = 2*(x1^2 - z1^4) */ \
    x64_p256_modAdd(t5, t5, t4);     /* t5 = 3*(x1^2 - z1^4) */ \
    x64_p256_modHalf(t5);            /* t5 = B = 3/2*(x1^2 - z1^4) */ \
    MUL(Z1, Y1, Z1);                 /* z3 = y1*z1 */ \
    SQR(Y1, Y1);                     /* y1 = y1^2 */ \
    MUL(t4, X1, Y1);                 /* t4 = A = x1*y1^2 */ \
    SQR(Y1, Y1);                     /* y1 = y1^4 */ \
    SQR(X1, t5);                     /* x1 = B^2 */ \
    x64_p256_modSub(X1, X1, t4); \
    x64_p256_modSub(X1, X1, t4);     /* x3 = B^2 - 2A */ \
    x64_p256_modSub(t4, t4, X1);     /* t4 = A - x3 */ \
    MUL(t4, t5, t4);                 /* t4 = B*(A - x3) */ \
    x64_p256_modSub(Y1, t4, Y1);     /* y3 = B*(A - x3) - y1^4 */ \
} while (0)

#define X64_P256_MADD_BODY(MUL, SQR) do { \
    uint64_t t1[4], t2[4], t3[4], t4[4]; \
    uint64_t hs_or; \
    SQR(t1, Z1);                     /* t1 = Z1^2 */ \
    MUL(t2, t1, Z1);                 /* t2 = Z1^3 */ \
    MUL(t1, t1, x2);                 /* t1 = U2 = x2 * Z1^2 */ \
    MUL(t2, t2, y2);                 /* t2 = S2 = y2 * Z1^3 */ \
    x64_p256_modSub(t1, t1, X1);     /* t1 = H = U2 - X1 */ \
    x64_p256_modSub(t2, t2, Y1);     /* t2 = R = S2 - Y1 */ \
    hs_or = (t1[0] | t2[0]) | (t1[1] | t2[1]) | (t1[2] | t2[2]) | (t1[3] | t2[3]); \
    MUL(Z1, Z1, t1);                 /* Z3 = Z1 * H */ \
    SQR(t3, t1);                     /* t3 = H^2 */ \
    MUL(t4, t3, t1);                 /* t4 = H^3 */ \
    MUL(t3, t3, X1);                 /* t3 = X1 * H^2 */ \
    SQR(X1, t2);                     /* X1 = R^2 */ \
    x64_p256_modSub(X1, X1, t4);     /* R^2 - H^3 */ \
    x64_p256_modDouble(t1, t3);      /* 2 * X1 * H^2 */ \
    x64_p256_modSub(X1, X1, t1);     /* X3 = R^2 - H^3 - 2*X1*H^2 */ \
    x64_p256_modSub(t3, t3, X1);     /* t3 = X1 * H^2 - X3 */ \
    MUL(t3, t3, t2);                 /* t3 = R * (X1 * H^2 - X3) */ \
    MUL(t4, t4, Y1);                 /* t4 = Y1 * H^3 */ \
    x64_p256_modSub(Y1, t3, t4);     /* Y3 = R*(X1*H^2 - X3) - Y1*H^3 */ \
    return x64_pt_is_zero_mask(hs_or); \
} while (0)

#if uECC_SQUARE_FUNC
    #define X64_P256_SQR_ADX_CALL(r, a)  x64_p256_sqr_adx((r), (a))
    #define X64_P256_SQR_BASE_CALL(r, a) x64_p256_sqr_base((r), (a))
#else
    #define X64_P256_SQR_ADX_CALL(r, a)  x64_p256_mul_adx((r), (a), (a))
    #define X64_P256_SQR_BASE_CALL(r, a) x64_p256_mul_base((r), (a), (a))
#endif

#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_double_jacobian_p256_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1) {
    X64_P256_DBL_BODY(x64_p256_mul_adx, X64_P256_SQR_ADX_CALL);
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static uint64_t x64_jacobian_madd_p256_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                           const uint64_t *x2, const uint64_t *y2) {
    X64_P256_MADD_BODY(x64_p256_mul_adx, X64_P256_SQR_ADX_CALL);
}
#endif

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_double_jacobian_p256_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1) {
    X64_P256_DBL_BODY(x64_p256_mul_base, X64_P256_SQR_BASE_CALL);
}

uECC_MAYBE_UNUSED
static uint64_t x64_jacobian_madd_p256_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                            const uint64_t *x2, const uint64_t *y2) {
    X64_P256_MADD_BODY(x64_p256_mul_base, X64_P256_SQR_BASE_CALL);
}
#endif

uECC_MAYBE_UNUSED
static void x64_double_jacobian_p256(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1) {
#if uECC_X64_STATIC_ADX
    x64_double_jacobian_p256_adx(X1, Y1, Z1);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_double_jacobian_p256_adx(X1, Y1, Z1); }
    else { x64_double_jacobian_p256_base(X1, Y1, Z1); }
#else
    x64_double_jacobian_p256_base(X1, Y1, Z1);
#endif
}

uECC_MAYBE_UNUSED
static uECC_word_t x64_jacobian_madd_p256(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1,
                                          const uECC_word_t *x2, const uECC_word_t *y2) {
#if uECC_X64_STATIC_ADX
    return x64_jacobian_madd_p256_adx(X1, Y1, Z1, x2, y2);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { return x64_jacobian_madd_p256_adx(X1, Y1, Z1, x2, y2); }
    return x64_jacobian_madd_p256_base(X1, Y1, Z1, x2, y2);
#else
    return x64_jacobian_madd_p256_base(X1, Y1, Z1, x2, y2);
#endif
}

#define asm_double_jacobian_secp256r1 1
#define asm_jacobian_madd_secp256r1 1

#undef X64_P256_DBL_BODY
#undef X64_P256_MADD_BODY
#undef X64_P256_SQR_ADX_CALL
#undef X64_P256_SQR_BASE_CALL
#endif /* uECC_USE_P256_MONT */

/* ============================================================================
   secp256k1: immediate-modulus add/sub/double/half (2^256 - p = 0x1000003D1) +
   fused double_jacobian & jacobian_madd
   ============================================================================ */

#if uECC_SUPPORTS_secp256k1

uECC_INLINE void x64_k256_modAdd(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t r0, r1, r2, r3, d0, d1, d2, d3, c, t0;
    __asm__ volatile (
        "movq    0(%[a]), %[r0]\n\t"
        "addq    0(%[b]), %[r0]\n\t"
        "movq    8(%[a]), %[r1]\n\t"
        "adcq    8(%[b]), %[r1]\n\t"
        "movq    16(%[a]), %[r2]\n\t"
        "adcq    16(%[b]), %[r2]\n\t"
        "movq    24(%[a]), %[r3]\n\t"
        "adcq    24(%[b]), %[r3]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "movq    %[r0], %[d0]\n\t"
        "movq    %[r1], %[d1]\n\t"
        "movq    %[r2], %[d2]\n\t"
        "movq    %[r3], %[d3]\n\t"
        "movabsq $0x1000003D1, %[t0]\n\t"
        "addq    %[t0], %[d0]\n\t"
        "adcq    $0, %[d1]\n\t"
        "adcq    $0, %[d2]\n\t"
        "adcq    $0, %[d3]\n\t"
        "adcq    $0, %[c]\n\t"
        "testq   %[c], %[c]\n\t"
        "cmovnzq %[d0], %[r0]\n\t"
        "cmovnzq %[d1], %[r1]\n\t"
        "cmovnzq %[d2], %[r2]\n\t"
        "cmovnzq %[d3], %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c), [t0] "=&r"(t0)
        : [a] "r"(a), [b] "r"(b)
        : "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_INLINE void x64_k256_modDouble(uint64_t *r, const uint64_t *a) {
    uint64_t r0, r1, r2, r3, d0, d1, d2, d3, c, t0;
    __asm__ volatile (
        "movq    0(%[a]), %[r0]\n\t"
        "movq    8(%[a]), %[r1]\n\t"
        "movq    16(%[a]), %[r2]\n\t"
        "movq    24(%[a]), %[r3]\n\t"
        "addq    %[r0], %[r0]\n\t"
        "adcq    %[r1], %[r1]\n\t"
        "adcq    %[r2], %[r2]\n\t"
        "adcq    %[r3], %[r3]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "movq    %[r0], %[d0]\n\t"
        "movq    %[r1], %[d1]\n\t"
        "movq    %[r2], %[d2]\n\t"
        "movq    %[r3], %[d3]\n\t"
        "movabsq $0x1000003D1, %[t0]\n\t"
        "addq    %[t0], %[d0]\n\t"
        "adcq    $0, %[d1]\n\t"
        "adcq    $0, %[d2]\n\t"
        "adcq    $0, %[d3]\n\t"
        "adcq    $0, %[c]\n\t"
        "testq   %[c], %[c]\n\t"
        "cmovnzq %[d0], %[r0]\n\t"
        "cmovnzq %[d1], %[r1]\n\t"
        "cmovnzq %[d2], %[r2]\n\t"
        "cmovnzq %[d3], %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c), [t0] "=&r"(t0)
        : [a] "r"(a)
        : "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_INLINE void x64_k256_modSub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t r0, r1, r2, r3, c, t0;
    __asm__ volatile (
        "movq    0(%[a]), %[r0]\n\t"
        "subq    0(%[b]), %[r0]\n\t"
        "movq    8(%[a]), %[r1]\n\t"
        "sbbq    8(%[b]), %[r1]\n\t"
        "movq    16(%[a]), %[r2]\n\t"
        "sbbq    16(%[b]), %[r2]\n\t"
        "movq    24(%[a]), %[r3]\n\t"
        "sbbq    24(%[b]), %[r3]\n\t"
        "sbbq    %[c], %[c]\n\t"
        "movabsq $0x1000003D1, %[t0]\n\t"
        "andq    %[c], %[t0]\n\t"
        "subq    %[t0], %[r0]\n\t"
        "sbbq    $0, %[r1]\n\t"
        "sbbq    $0, %[r2]\n\t"
        "sbbq    $0, %[r3]\n\t"
        : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3),
          [c] "=&r"(c), [t0] "=&r"(t0)
        : [a] "r"(a), [b] "r"(b)
        : "cc", "memory"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_INLINE void x64_k256_modHalf(uint64_t *a) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t odd, m, t0;
    __asm__ volatile (
        "movq    %[a0], %[odd]\n\t"
        "andl    $1, %k[odd]\n\t"
        "movq    %[odd], %[m]\n\t"
        "negq    %[m]\n\t"
        "movabsq $0x1000003D1, %[t0]\n\t"
        "andq    %[m], %[t0]\n\t"
        "subq    %[t0], %[a0]\n\t"
        "sbbq    $0, %[a1]\n\t"
        "sbbq    $0, %[a2]\n\t"
        "sbbq    $0, %[a3]\n\t"
        "sbbq    $0, %[odd]\n\t"
        "shrdq   $1, %[a1], %[a0]\n\t"
        "shrdq   $1, %[a2], %[a1]\n\t"
        "shrdq   $1, %[a3], %[a2]\n\t"
        "shrdq   $1, %[odd], %[a3]\n\t"
        : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2), [a3] "+&r"(a3),
          [odd] "=&r"(odd), [m] "=&r"(m), [t0] "=&r"(t0)
        :
        : "cc"
    );
    a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3;
}

#define X64_K256_DBL_BODY(MUL, SQR) do { \
    uint64_t t4[4], t5[4]; \
    SQR(t5, Y1);                     /* t5 = y1^2 */ \
    MUL(t4, X1, t5);                 /* t4 = A = x1*y1^2 */ \
    SQR(X1, X1);                     /* x1 = x1^2 */ \
    SQR(t5, t5);                     /* t5 = y1^4 */ \
    MUL(Z1, Y1, Z1);                 /* z3 = y1*z1 */ \
    x64_k256_modDouble(Y1, X1);      /* y1 = 2*x1^2 */ \
    x64_k256_modAdd(Y1, Y1, X1);     /* y1 = 3*x1^2 */ \
    x64_k256_modHalf(Y1);            /* y1 = B = 3/2*x1^2 */ \
    SQR(X1, Y1);                     /* x1 = B^2 */ \
    x64_k256_modSub(X1, X1, t4); \
    x64_k256_modSub(X1, X1, t4);     /* x3 = B^2 - 2A */ \
    x64_k256_modSub(t4, t4, X1);     /* t4 = A - x3 */ \
    MUL(Y1, Y1, t4);                 /* y1 = B*(A - x3) */ \
    x64_k256_modSub(Y1, Y1, t5);     /* y3 = B*(A - x3) - y1^4 */ \
} while (0)

#define X64_K256_MADD_BODY(MUL, SQR) do { \
    uint64_t t1[4], t2[4], t3[4], t4[4]; \
    uint64_t hs_or; \
    SQR(t1, Z1);                     /* t1 = Z1^2 */ \
    MUL(t2, t1, Z1);                 /* t2 = Z1^3 */ \
    MUL(t1, t1, x2);                 /* t1 = U2 */ \
    MUL(t2, t2, y2);                 /* t2 = S2 */ \
    x64_k256_modSub(t1, t1, X1);     /* t1 = H */ \
    x64_k256_modSub(t2, t2, Y1);     /* t2 = R */ \
    hs_or = (t1[0] | t2[0]) | (t1[1] | t2[1]) | (t1[2] | t2[2]) | (t1[3] | t2[3]); \
    MUL(Z1, Z1, t1);                 /* Z3 = Z1 * H */ \
    SQR(t3, t1);                     /* t3 = H^2 */ \
    MUL(t4, t3, t1);                 /* t4 = H^3 */ \
    MUL(t3, t3, X1);                 /* t3 = X1 * H^2 */ \
    SQR(X1, t2);                     /* X1 = R^2 */ \
    x64_k256_modSub(X1, X1, t4); \
    x64_k256_modDouble(t1, t3); \
    x64_k256_modSub(X1, X1, t1);     /* X3 */ \
    x64_k256_modSub(t3, t3, X1); \
    MUL(t3, t3, t2); \
    MUL(t4, t4, Y1); \
    x64_k256_modSub(Y1, t3, t4);     /* Y3 */ \
    return x64_pt_is_zero_mask(hs_or); \
} while (0)

#if uECC_SQUARE_FUNC
    #define X64_K256_SQR_ADX_CALL(r, a)  x64_k256_sqr_adx((r), (a))
    #define X64_K256_SQR_BASE_CALL(r, a) x64_k256_sqr_base((r), (a))
#else
    #define X64_K256_SQR_ADX_CALL(r, a)  x64_k256_mul_adx((r), (a), (a))
    #define X64_K256_SQR_BASE_CALL(r, a) x64_k256_mul_base((r), (a), (a))
#endif

#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_double_jacobian_k256_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1) {
    X64_K256_DBL_BODY(x64_k256_mul_adx, X64_K256_SQR_ADX_CALL);
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static uint64_t x64_jacobian_madd_k256_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                           const uint64_t *x2, const uint64_t *y2) {
    X64_K256_MADD_BODY(x64_k256_mul_adx, X64_K256_SQR_ADX_CALL);
}
#endif

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_double_jacobian_k256_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1) {
    X64_K256_DBL_BODY(x64_k256_mul_base, X64_K256_SQR_BASE_CALL);
}

uECC_MAYBE_UNUSED
static uint64_t x64_jacobian_madd_k256_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                            const uint64_t *x2, const uint64_t *y2) {
    X64_K256_MADD_BODY(x64_k256_mul_base, X64_K256_SQR_BASE_CALL);
}
#endif

uECC_MAYBE_UNUSED
static void x64_double_jacobian_k256(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1) {
#if uECC_X64_STATIC_ADX
    x64_double_jacobian_k256_adx(X1, Y1, Z1);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_double_jacobian_k256_adx(X1, Y1, Z1); }
    else { x64_double_jacobian_k256_base(X1, Y1, Z1); }
#else
    x64_double_jacobian_k256_base(X1, Y1, Z1);
#endif
}

uECC_MAYBE_UNUSED
static uECC_word_t x64_jacobian_madd_k256(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1,
                                          const uECC_word_t *x2, const uECC_word_t *y2) {
#if uECC_X64_STATIC_ADX
    return x64_jacobian_madd_k256_adx(X1, Y1, Z1, x2, y2);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { return x64_jacobian_madd_k256_adx(X1, Y1, Z1, x2, y2); }
    return x64_jacobian_madd_k256_base(X1, Y1, Z1, x2, y2);
#else
    return x64_jacobian_madd_k256_base(X1, Y1, Z1, x2, y2);
#endif
}

#define asm_double_jacobian_secp256k1 1
#define asm_jacobian_madd_secp256k1 1

#undef X64_K256_DBL_BODY
#undef X64_K256_MADD_BODY
#undef X64_K256_SQR_ADX_CALL
#undef X64_K256_SQR_BASE_CALL
#endif /* uECC_SUPPORTS_secp256k1 */

/* ============================================================================
   Inline 4-word and 6-word general-modulus add/sub/double/half helpers
   for secp384r1 & Brainpool (zero word-count branches, zero spills)
   ============================================================================ */

#if uECC_SUPPORTS_brainpoolP256r1
uECC_INLINE void x64_modAdd_4(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *p) {
    uint64_t s0, s1, s2, s3, d0, d1, d2, d3, c;
    __asm__ volatile (
        "movq    0(%[a]), %[s0]\n\t"
        "addq    0(%[b]), %[s0]\n\t"
        "movq    8(%[a]), %[s1]\n\t"
        "adcq    8(%[b]), %[s1]\n\t"
        "movq    16(%[a]), %[s2]\n\t"
        "adcq    16(%[b]), %[s2]\n\t"
        "movq    24(%[a]), %[s3]\n\t"
        "adcq    24(%[b]), %[s3]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "movq    %[s0], %[d0]\n\t"
        "movq    %[s1], %[d1]\n\t"
        "movq    %[s2], %[d2]\n\t"
        "movq    %[s3], %[d3]\n\t"
        "subq    0(%[p]), %[d0]\n\t"
        "sbbq    8(%[p]), %[d1]\n\t"
        "sbbq    16(%[p]), %[d2]\n\t"
        "sbbq    24(%[p]), %[d3]\n\t"
        "sbbq    $0, %[c]\n\t"
        "cmovncq %[d0], %[s0]\n\t"
        "cmovncq %[d1], %[s1]\n\t"
        "cmovncq %[d2], %[s2]\n\t"
        "cmovncq %[d3], %[s3]\n\t"
        : [s0] "=&r"(s0), [s1] "=&r"(s1), [s2] "=&r"(s2), [s3] "=&r"(s3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c)
        : [a] "r"(a), [b] "r"(b), [p] "r"(p)
        : "cc", "memory"
    );
    r[0] = s0; r[1] = s1; r[2] = s2; r[3] = s3;
}

uECC_INLINE void x64_modSub_4(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *p) {
    uint64_t s0, s1, s2, s3, d0, d1, d2, d3, c;
    __asm__ volatile (
        "movq    0(%[a]), %[s0]\n\t"
        "subq    0(%[b]), %[s0]\n\t"
        "movq    8(%[a]), %[s1]\n\t"
        "sbbq    8(%[b]), %[s1]\n\t"
        "movq    16(%[a]), %[s2]\n\t"
        "sbbq    16(%[b]), %[s2]\n\t"
        "movq    24(%[a]), %[s3]\n\t"
        "sbbq    24(%[b]), %[s3]\n\t"
        "sbbq    %[c], %[c]\n\t"
        "movq    %[s0], %[d0]\n\t"
        "movq    %[s1], %[d1]\n\t"
        "movq    %[s2], %[d2]\n\t"
        "movq    %[s3], %[d3]\n\t"
        "addq    0(%[p]), %[d0]\n\t"
        "adcq    8(%[p]), %[d1]\n\t"
        "adcq    16(%[p]), %[d2]\n\t"
        "adcq    24(%[p]), %[d3]\n\t"
        "testq   %[c], %[c]\n\t"
        "cmovnzq %[d0], %[s0]\n\t"
        "cmovnzq %[d1], %[s1]\n\t"
        "cmovnzq %[d2], %[s2]\n\t"
        "cmovnzq %[d3], %[s3]\n\t"
        : [s0] "=&r"(s0), [s1] "=&r"(s1), [s2] "=&r"(s2), [s3] "=&r"(s3),
          [d0] "=&r"(d0), [d1] "=&r"(d1), [d2] "=&r"(d2), [d3] "=&r"(d3),
          [c] "=&r"(c)
        : [a] "r"(a), [b] "r"(b), [p] "r"(p)
        : "cc", "memory"
    );
    r[0] = s0; r[1] = s1; r[2] = s2; r[3] = s3;
}
#endif /* uECC_SUPPORTS_brainpoolP256r1 */

#if uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1
uECC_INLINE void x64_modAdd_6(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *p) {
    uint64_t d0, d1, d2, d3, d4, d5, t, c;
    __asm__ volatile (
        "movq    0(%[a]), %[d0]\n\t"
        "addq    0(%[b]), %[d0]\n\t"
        "movq    8(%[a]), %[d1]\n\t"
        "adcq    8(%[b]), %[d1]\n\t"
        "movq    16(%[a]), %[d2]\n\t"
        "adcq    16(%[b]), %[d2]\n\t"
        "movq    24(%[a]), %[d3]\n\t"
        "adcq    24(%[b]), %[d3]\n\t"
        "movq    32(%[a]), %[d4]\n\t"
        "adcq    32(%[b]), %[d4]\n\t"
        "movq    40(%[a]), %[d5]\n\t"
        "adcq    40(%[b]), %[d5]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "movq    %[d0], %%xmm0\n\t"
        "movq    %[d1], %%xmm1\n\t"
        "movq    %[d2], %%xmm2\n\t"
        "movq    %[d3], %%xmm3\n\t"
        "movq    %[d4], %%xmm4\n\t"
        "movq    %[d5], %%xmm5\n\t"
        "subq    0(%[p]), %[d0]\n\t"
        "sbbq    8(%[p]), %[d1]\n\t"
        "sbbq    16(%[p]), %[d2]\n\t"
        "sbbq    24(%[p]), %[d3]\n\t"
        "sbbq    32(%[p]), %[d4]\n\t"
        "sbbq    40(%[p]), %[d5]\n\t"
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
        : [a] "r"(a), [b] "r"(b), [p] "r"(p)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    r[0] = d0; r[1] = d1; r[2] = d2; r[3] = d3; r[4] = d4; r[5] = d5;
}

uECC_INLINE void x64_modSub_6(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *p) {
    uint64_t d0, d1, d2, d3, d4, d5, t, c;
    __asm__ volatile (
        "movq    0(%[a]), %[d0]\n\t"
        "subq    0(%[b]), %[d0]\n\t"
        "movq    8(%[a]), %[d1]\n\t"
        "sbbq    8(%[b]), %[d1]\n\t"
        "movq    16(%[a]), %[d2]\n\t"
        "sbbq    16(%[b]), %[d2]\n\t"
        "movq    24(%[a]), %[d3]\n\t"
        "sbbq    24(%[b]), %[d3]\n\t"
        "movq    32(%[a]), %[d4]\n\t"
        "sbbq    32(%[b]), %[d4]\n\t"
        "movq    40(%[a]), %[d5]\n\t"
        "sbbq    40(%[b]), %[d5]\n\t"
        "sbbq    %[c], %[c]\n\t"
        "movq    %[d0], %%xmm0\n\t"
        "movq    %[d1], %%xmm1\n\t"
        "movq    %[d2], %%xmm2\n\t"
        "movq    %[d3], %%xmm3\n\t"
        "movq    %[d4], %%xmm4\n\t"
        "movq    %[d5], %%xmm5\n\t"
        "addq    0(%[p]), %[d0]\n\t"
        "adcq    8(%[p]), %[d1]\n\t"
        "adcq    16(%[p]), %[d2]\n\t"
        "adcq    24(%[p]), %[d3]\n\t"
        "adcq    32(%[p]), %[d4]\n\t"
        "adcq    40(%[p]), %[d5]\n\t"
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
        : [a] "r"(a), [b] "r"(b), [p] "r"(p)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    r[0] = d0; r[1] = d1; r[2] = d2; r[3] = d3; r[4] = d4; r[5] = d5;
}
#endif /* uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1 */

/* ============================================================================
   secp384r1: single-dispatch double_jacobian & jacobian_madd
   ============================================================================ */

#if uECC_SUPPORTS_secp384r1
uECC_INLINE void x64_p384_modHalf(uint64_t *a, const uint64_t *p) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5];
    uint64_t c, z, t;
    __asm__ volatile (
        "movq    %[a0], %%xmm0\n\t"
        "movq    %[a1], %%xmm1\n\t"
        "movq    %[a2], %%xmm2\n\t"
        "movq    %[a3], %%xmm3\n\t"
        "movq    %[a4], %%xmm4\n\t"
        "movq    %[a5], %%xmm5\n\t"
        "addq    0(%[p]), %[a0]\n\t"
        "adcq    8(%[p]), %[a1]\n\t"
        "adcq    16(%[p]), %[a2]\n\t"
        "adcq    24(%[p]), %[a3]\n\t"
        "adcq    32(%[p]), %[a4]\n\t"
        "adcq    40(%[p]), %[a5]\n\t"
        "movl    $0, %k[c]\n\t"
        "adcq    $0, %[c]\n\t"
        "xorl    %k[z], %k[z]\n\t"
        "movq    %%xmm0, %[t]\n\t"
        "testq   $1, %[t]\n\t"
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
        "cmovzq  %[z], %[c]\n\t"
        "shrdq   $1, %[a1], %[a0]\n\t"
        "shrdq   $1, %[a2], %[a1]\n\t"
        "shrdq   $1, %[a3], %[a2]\n\t"
        "shrdq   $1, %[a4], %[a3]\n\t"
        "shrdq   $1, %[a5], %[a4]\n\t"
        "shrdq   $1, %[c],  %[a5]\n\t"
        : [a0] "+&r"(a0), [a1] "+&r"(a1), [a2] "+&r"(a2),
          [a3] "+&r"(a3), [a4] "+&r"(a4), [a5] "+&r"(a5),
          [c] "=&r"(c), [z] "=&r"(z), [t] "=&r"(t)
        : [p] "r"(p)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3; a[4] = a4; a[5] = a5;
}

#define X64_P384_FMUL(MUL, r, a, b) do { \
    uint64_t pr_[12]; MUL(pr_, (a), (b)); vli_mmod_fast_secp384r1((r), pr_); \
} while (0)
#if uECC_SQUARE_FUNC
    #define X64_P384_FSQR(MUL, SQR, r, a) do { \
        uint64_t pr_[12]; SQR(pr_, (a)); vli_mmod_fast_secp384r1((r), pr_); \
    } while (0)
#else
    #define X64_P384_FSQR(MUL, SQR, r, a) X64_P384_FMUL(MUL, (r), (a), (a))
#endif

#define X64_P384_DBL_BODY(MUL, SQR) do { \
    uint64_t t4[6], t5[6]; \
    X64_P384_FSQR(MUL, SQR, t4, Z1); \
    x64_modAdd_6(t5, X1, t4, p); \
    x64_modSub_6(t4, X1, t4, p); \
    X64_P384_FMUL(MUL, t5, t5, t4); \
    x64_modAdd_6(t4, t5, t5, p); \
    x64_modAdd_6(t5, t5, t4, p); \
    x64_p384_modHalf(t5, p); \
    X64_P384_FMUL(MUL, Z1, Y1, Z1); \
    X64_P384_FSQR(MUL, SQR, Y1, Y1); \
    X64_P384_FMUL(MUL, t4, X1, Y1); \
    X64_P384_FSQR(MUL, SQR, Y1, Y1); \
    X64_P384_FSQR(MUL, SQR, X1, t5); \
    x64_modSub_6(X1, X1, t4, p); \
    x64_modSub_6(X1, X1, t4, p); \
    x64_modSub_6(t4, t4, X1, p); \
    X64_P384_FMUL(MUL, t4, t5, t4); \
    x64_modSub_6(Y1, t4, Y1, p); \
} while (0)

#define X64_P384_MADD_BODY(MUL, SQR) do { \
    uint64_t t1[6], t2[6], t3[6], t4[6]; \
    uint64_t hs_or; \
    X64_P384_FSQR(MUL, SQR, t1, Z1); \
    X64_P384_FMUL(MUL, t2, t1, Z1); \
    X64_P384_FMUL(MUL, t1, t1, x2); \
    X64_P384_FMUL(MUL, t2, t2, y2); \
    x64_modSub_6(t1, t1, X1, p); \
    x64_modSub_6(t2, t2, Y1, p); \
    hs_or = (t1[0] | t2[0]) | (t1[1] | t2[1]) | (t1[2] | t2[2]) | \
            (t1[3] | t2[3]) | (t1[4] | t2[4]) | (t1[5] | t2[5]); \
    X64_P384_FMUL(MUL, Z1, Z1, t1); \
    X64_P384_FSQR(MUL, SQR, t3, t1); \
    X64_P384_FMUL(MUL, t4, t3, t1); \
    X64_P384_FMUL(MUL, t3, t3, X1); \
    X64_P384_FSQR(MUL, SQR, X1, t2); \
    x64_modSub_6(X1, X1, t4, p); \
    x64_modAdd_6(t1, t3, t3, p); \
    x64_modSub_6(X1, X1, t1, p); \
    x64_modSub_6(t3, t3, X1, p); \
    X64_P384_FMUL(MUL, t3, t3, t2); \
    X64_P384_FMUL(MUL, t4, t4, Y1); \
    x64_modSub_6(Y1, t3, t4, p); \
    return x64_pt_is_zero_mask(hs_or); \
} while (0)

#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_double_jacobian_p384_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1, const uint64_t *p) {
    X64_P384_DBL_BODY(x64_mult_6_adx, x64_square_6_adx);
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static uint64_t x64_jacobian_madd_p384_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                           const uint64_t *x2, const uint64_t *y2, const uint64_t *p) {
    X64_P384_MADD_BODY(x64_mult_6_adx, x64_square_6_adx);
}
#endif

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_double_jacobian_p384_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1, const uint64_t *p) {
    X64_P384_DBL_BODY(x64_mult_6_base, x64_square_6_base);
}

uECC_MAYBE_UNUSED
static uint64_t x64_jacobian_madd_p384_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                            const uint64_t *x2, const uint64_t *y2, const uint64_t *p) {
    X64_P384_MADD_BODY(x64_mult_6_base, x64_square_6_base);
}
#endif

uECC_MAYBE_UNUSED
static void x64_double_jacobian_p384(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1,
                                     const uECC_word_t *p) {
#if uECC_X64_STATIC_ADX
    x64_double_jacobian_p384_adx(X1, Y1, Z1, p);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { x64_double_jacobian_p384_adx(X1, Y1, Z1, p); }
    else { x64_double_jacobian_p384_base(X1, Y1, Z1, p); }
#else
    x64_double_jacobian_p384_base(X1, Y1, Z1, p);
#endif
}

uECC_MAYBE_UNUSED
static uECC_word_t x64_jacobian_madd_p384(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1,
                                          const uECC_word_t *x2, const uECC_word_t *y2,
                                          const uECC_word_t *p) {
#if uECC_X64_STATIC_ADX
    return x64_jacobian_madd_p384_adx(X1, Y1, Z1, x2, y2, p);
#elif uECC_X64_CAN_ADX
    if (uECC_X64_HAS_ADX()) { return x64_jacobian_madd_p384_adx(X1, Y1, Z1, x2, y2, p); }
    return x64_jacobian_madd_p384_base(X1, Y1, Z1, x2, y2, p);
#else
    return x64_jacobian_madd_p384_base(X1, Y1, Z1, x2, y2, p);
#endif
}

#define asm_double_jacobian_secp384r1 1
#define asm_jacobian_madd_secp384r1 1

#undef X64_P384_FMUL
#undef X64_P384_FSQR
#undef X64_P384_DBL_BODY
#undef X64_P384_MADD_BODY
#endif /* uECC_SUPPORTS_secp384r1 */

/* ============================================================================
   Brainpool (P-256 / P-384, Montgomery domain):
   Modified Jacobian (X, Y, Z, W = a*Z^4) for n consecutive doublings (saves
   ~20% field ops on runs of 2+ doublings) + single-dispatch jacobian_madd
   ============================================================================ */

#if uECC_USE_BRAINPOOL_MONT

#if uECC_SUPPORTS_brainpoolP256r1
#if uECC_SQUARE_FUNC
    #define X64_BP4_FSQR_ADX(r, a, p, m0) do { \
        uint64_t pr_[8]; x64_square_4_adx(pr_, (a)); x64_mont_redc_4_adx((r), pr_, (p), (m0)); \
    } while (0)
    #define X64_BP4_FSQR_BASE(r, a, p, m0) do { \
        uint64_t pr_[8]; x64_square_4_base(pr_, (a)); x64_mont_redc_4_base((r), pr_, (p), (m0)); \
    } while (0)
#else
    #define X64_BP4_FSQR_ADX(r, a, p, m0)  x64_mont_mult_4_adx((r), (a), (a), (p), (m0))
    #define X64_BP4_FSQR_BASE(r, a, p, m0) x64_mont_mult_4_base((r), (a), (a), (p), (m0))
#endif

#define X64_BP_DBLN_BODY(NW, ADD, SUB, MUL, SQR) do { \
    uint64_t W[NW], xx[NW], yy[NW], yyyy[NW], s[NW], m[NW], t[NW]; \
    int step; \
    SQR(t, Z1, p, m0);                    /* t = Z^2 */ \
    SQR(t, t, p, m0);                     /* t = Z^4 */ \
    MUL(W, t, a_coeff, p, m0);            /* W = a * Z^4 */ \
    for (step = 0; step < count; ++step) { \
        SQR(xx, X1, p, m0);               /* xx = X^2 */ \
        SQR(yy, Y1, p, m0);               /* yy = Y^2 */ \
        SQR(yyyy, yy, p, m0);             /* yyyy = Y^4 */ \
        ADD(s, X1, yy, p);                /* s = X + Y^2 */ \
        SQR(s, s, p, m0);                 /* s = (X + Y^2)^2 */ \
        SUB(s, s, xx, p); \
        SUB(s, s, yyyy, p);               /* s = 2*X*Y^2 */ \
        ADD(s, s, s, p);                  /* s = S = 4*X*Y^2 */ \
        ADD(m, xx, xx, p); \
        ADD(m, m, xx, p); \
        ADD(m, m, W, p);                  /* m = M = 3*X^2 + W */ \
        SQR(X1, m, p, m0);                /* X1 = M^2 */ \
        SUB(X1, X1, s, p); \
        SUB(X1, X1, s, p);                /* X3 = M^2 - 2*S */ \
        ADD(t, yyyy, yyyy, p);            /* 2*Y^4 */ \
        ADD(t, t, t, p);                  /* 4*Y^4 */ \
        ADD(t, t, t, p);                  /* t = 8*Y^4 */ \
        MUL(Z1, Y1, Z1, p, m0);           /* Y*Z */ \
        ADD(Z1, Z1, Z1, p);               /* Z3 = 2*Y*Z */ \
        SUB(s, s, X1, p);                 /* S - X3 */ \
        MUL(Y1, m, s, p, m0);             /* M*(S - X3) */ \
        SUB(Y1, Y1, t, p);                /* Y3 = M*(S - X3) - 8*Y^4 */ \
        if (step + 1 < count) { \
            ADD(t, t, t, p);              /* 16*Y^4 */ \
            MUL(W, W, t, p, m0);          /* W3 = 16*Y^4*W */ \
        } \
    } \
} while (0)

#define X64_BP_MADD_BODY(NW, ADD, SUB, MUL, SQR) do { \
    uint64_t t1[NW], t2[NW], t3[NW], t4[NW]; \
    uint64_t hs_or = 0; \
    int i_; \
    SQR(t1, Z1, p, m0); \
    MUL(t2, t1, Z1, p, m0); \
    MUL(t1, t1, x2, p, m0); \
    MUL(t2, t2, y2, p, m0); \
    SUB(t1, t1, X1, p); \
    SUB(t2, t2, Y1, p); \
    for (i_ = 0; i_ < NW; ++i_) { hs_or |= t1[i_] | t2[i_]; } \
    MUL(Z1, Z1, t1, p, m0); \
    SQR(t3, t1, p, m0); \
    MUL(t4, t3, t1, p, m0); \
    MUL(t3, t3, X1, p, m0); \
    SQR(X1, t2, p, m0); \
    SUB(X1, X1, t4, p); \
    ADD(t1, t3, t3, p); \
    SUB(X1, X1, t1, p); \
    SUB(t3, t3, X1, p); \
    MUL(t3, t3, t2, p, m0); \
    MUL(t4, t4, Y1, p, m0); \
    SUB(Y1, t3, t4, p); \
    return x64_pt_is_zero_mask(hs_or); \
} while (0)

#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_bp256_dbln_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1, int count,
                               const uint64_t *p, const uint64_t *a_coeff, uint64_t m0) {
    X64_BP_DBLN_BODY(4, x64_modAdd_4, x64_modSub_4, x64_mont_mult_4_adx, X64_BP4_FSQR_ADX);
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static uint64_t x64_bp256_madd_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                   const uint64_t *x2, const uint64_t *y2,
                                   const uint64_t *p, uint64_t m0) {
    X64_BP_MADD_BODY(4, x64_modAdd_4, x64_modSub_4, x64_mont_mult_4_adx, X64_BP4_FSQR_ADX);
}
#endif

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_bp256_dbln_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1, int count,
                                const uint64_t *p, const uint64_t *a_coeff, uint64_t m0) {
    X64_BP_DBLN_BODY(4, x64_modAdd_4, x64_modSub_4, x64_mont_mult_4_base, X64_BP4_FSQR_BASE);
}

uECC_MAYBE_UNUSED
static uint64_t x64_bp256_madd_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                    const uint64_t *x2, const uint64_t *y2,
                                    const uint64_t *p, uint64_t m0) {
    X64_BP_MADD_BODY(4, x64_modAdd_4, x64_modSub_4, x64_mont_mult_4_base, X64_BP4_FSQR_BASE);
}
#endif
#endif /* uECC_SUPPORTS_brainpoolP256r1 */

#if uECC_SUPPORTS_brainpoolP384r1
#define X64_BP6_FMUL_BASE(r, a, b, p, m0) do { \
    uint64_t pr_[12]; x64_mult_6_base(pr_, (a), (b)); x64_mont_redc_6_base((r), pr_, (p), (m0)); \
} while (0)
#if uECC_SQUARE_FUNC
    #define X64_BP6_FSQR_ADX(r, a, p, m0) do { \
        uint64_t pr_[12]; x64_square_6_adx(pr_, (a)); x64_mont_redc_6_adx((r), pr_, (p), (m0)); \
    } while (0)
    #define X64_BP6_FSQR_BASE(r, a, p, m0) do { \
        uint64_t pr_[12]; x64_square_6_base(pr_, (a)); x64_mont_redc_6_base((r), pr_, (p), (m0)); \
    } while (0)
#else
    #define X64_BP6_FSQR_ADX(r, a, p, m0)  x64_mont_mult_6_adx((r), (a), (a), (p), (m0))
    #define X64_BP6_FSQR_BASE(r, a, p, m0) X64_BP6_FMUL_BASE((r), (a), (a), (p), (m0))
#endif

#ifndef X64_BP_DBLN_BODY
#define X64_BP_DBLN_BODY(NW, ADD, SUB, MUL, SQR) do { \
    uint64_t W[NW], xx[NW], yy[NW], yyyy[NW], s[NW], m[NW], t[NW]; \
    int step; \
    SQR(t, Z1, p, m0); \
    SQR(t, t, p, m0); \
    MUL(W, t, a_coeff, p, m0); \
    for (step = 0; step < count; ++step) { \
        SQR(xx, X1, p, m0); \
        SQR(yy, Y1, p, m0); \
        SQR(yyyy, yy, p, m0); \
        ADD(s, X1, yy, p); \
        SQR(s, s, p, m0); \
        SUB(s, s, xx, p); \
        SUB(s, s, yyyy, p); \
        ADD(s, s, s, p); \
        ADD(m, xx, xx, p); \
        ADD(m, m, xx, p); \
        ADD(m, m, W, p); \
        SQR(X1, m, p, m0); \
        SUB(X1, X1, s, p); \
        SUB(X1, X1, s, p); \
        ADD(t, yyyy, yyyy, p); \
        ADD(t, t, t, p); \
        ADD(t, t, t, p); \
        MUL(Z1, Y1, Z1, p, m0); \
        ADD(Z1, Z1, Z1, p); \
        SUB(s, s, X1, p); \
        MUL(Y1, m, s, p, m0); \
        SUB(Y1, Y1, t, p); \
        if (step + 1 < count) { \
            ADD(t, t, t, p); \
            MUL(W, W, t, p, m0); \
        } \
    } \
} while (0)
#endif

#ifndef X64_BP_MADD_BODY
#define X64_BP_MADD_BODY(NW, ADD, SUB, MUL, SQR) do { \
    uint64_t t1[NW], t2[NW], t3[NW], t4[NW]; \
    uint64_t hs_or = 0; \
    int i_; \
    SQR(t1, Z1, p, m0); \
    MUL(t2, t1, Z1, p, m0); \
    MUL(t1, t1, x2, p, m0); \
    MUL(t2, t2, y2, p, m0); \
    SUB(t1, t1, X1, p); \
    SUB(t2, t2, Y1, p); \
    for (i_ = 0; i_ < NW; ++i_) { hs_or |= t1[i_] | t2[i_]; } \
    MUL(Z1, Z1, t1, p, m0); \
    SQR(t3, t1, p, m0); \
    MUL(t4, t3, t1, p, m0); \
    MUL(t3, t3, X1, p, m0); \
    SQR(X1, t2, p, m0); \
    SUB(X1, X1, t4, p); \
    ADD(t1, t3, t3, p); \
    SUB(X1, X1, t1, p); \
    SUB(t3, t3, X1, p); \
    MUL(t3, t3, t2, p, m0); \
    MUL(t4, t4, Y1, p, m0); \
    SUB(Y1, t3, t4, p); \
    return x64_pt_is_zero_mask(hs_or); \
} while (0)
#endif

#if uECC_X64_CAN_ADX
uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static void x64_bp384_dbln_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1, int count,
                               const uint64_t *p, const uint64_t *a_coeff, uint64_t m0) {
    X64_BP_DBLN_BODY(6, x64_modAdd_6, x64_modSub_6, x64_mont_mult_6_adx, X64_BP6_FSQR_ADX);
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_ADX
static uint64_t x64_bp384_madd_adx(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                   const uint64_t *x2, const uint64_t *y2,
                                   const uint64_t *p, uint64_t m0) {
    X64_BP_MADD_BODY(6, x64_modAdd_6, x64_modSub_6, x64_mont_mult_6_adx, X64_BP6_FSQR_ADX);
}
#endif

#if !uECC_X64_STATIC_ADX
uECC_MAYBE_UNUSED
static void x64_bp384_dbln_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1, int count,
                                const uint64_t *p, const uint64_t *a_coeff, uint64_t m0) {
    X64_BP_DBLN_BODY(6, x64_modAdd_6, x64_modSub_6, X64_BP6_FMUL_BASE, X64_BP6_FSQR_BASE);
}

uECC_MAYBE_UNUSED
static uint64_t x64_bp384_madd_base(uint64_t *X1, uint64_t *Y1, uint64_t *Z1,
                                    const uint64_t *x2, const uint64_t *y2,
                                    const uint64_t *p, uint64_t m0) {
    X64_BP_MADD_BODY(6, x64_modAdd_6, x64_modSub_6, X64_BP6_FMUL_BASE, X64_BP6_FSQR_BASE);
}
#endif
#endif /* uECC_SUPPORTS_brainpoolP384r1 */

uECC_MAYBE_UNUSED
static void x64_double_jacobian_n_brainpool(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1,
                                            int count, uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uint64_t *p = curve->p;
    const uint64_t *a_coeff = curve->a_coeff;
    uint64_t m0 = curve->mont_m0inv;
#if uECC_SUPPORTS_brainpoolP256r1
    if (nw == 4) {
#if uECC_X64_STATIC_ADX
        x64_bp256_dbln_adx(X1, Y1, Z1, count, p, a_coeff, m0);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { x64_bp256_dbln_adx(X1, Y1, Z1, count, p, a_coeff, m0); }
        else { x64_bp256_dbln_base(X1, Y1, Z1, count, p, a_coeff, m0); }
#else
        x64_bp256_dbln_base(X1, Y1, Z1, count, p, a_coeff, m0);
#endif
        return;
    }
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (nw == 6) {
#if uECC_X64_STATIC_ADX
        x64_bp384_dbln_adx(X1, Y1, Z1, count, p, a_coeff, m0);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { x64_bp384_dbln_adx(X1, Y1, Z1, count, p, a_coeff, m0); }
        else { x64_bp384_dbln_base(X1, Y1, Z1, count, p, a_coeff, m0); }
#else
        x64_bp384_dbln_base(X1, Y1, Z1, count, p, a_coeff, m0);
#endif
        return;
    }
#endif
    (void)X1; (void)Y1; (void)Z1; (void)count; (void)nw; (void)p; (void)a_coeff; (void)m0;
}

uECC_MAYBE_UNUSED
static uECC_word_t x64_jacobian_madd_brainpool(uECC_word_t *X1, uECC_word_t *Y1, uECC_word_t *Z1,
                                               const uECC_word_t *x2, const uECC_word_t *y2,
                                               uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uint64_t *p = curve->p;
    uint64_t m0 = curve->mont_m0inv;
#if uECC_SUPPORTS_brainpoolP256r1
    if (nw == 4) {
#if uECC_X64_STATIC_ADX
        return x64_bp256_madd_adx(X1, Y1, Z1, x2, y2, p, m0);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { return x64_bp256_madd_adx(X1, Y1, Z1, x2, y2, p, m0); }
        return x64_bp256_madd_base(X1, Y1, Z1, x2, y2, p, m0);
#else
        return x64_bp256_madd_base(X1, Y1, Z1, x2, y2, p, m0);
#endif
    }
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (nw == 6) {
#if uECC_X64_STATIC_ADX
        return x64_bp384_madd_adx(X1, Y1, Z1, x2, y2, p, m0);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { return x64_bp384_madd_adx(X1, Y1, Z1, x2, y2, p, m0); }
        return x64_bp384_madd_base(X1, Y1, Z1, x2, y2, p, m0);
#else
        return x64_bp384_madd_base(X1, Y1, Z1, x2, y2, p, m0);
#endif
    }
#endif
    (void)X1; (void)Y1; (void)Z1; (void)x2; (void)y2; (void)nw; (void)p; (void)m0;
    return 0;
}

#define asm_double_jacobian_n_brainpool 1
#define asm_jacobian_madd_brainpool 1

#ifdef X64_BP4_FSQR_ADX
    #undef X64_BP4_FSQR_ADX
    #undef X64_BP4_FSQR_BASE
#endif
#ifdef X64_BP6_FSQR_ADX
    #undef X64_BP6_FSQR_ADX
    #undef X64_BP6_FSQR_BASE
    #undef X64_BP6_FMUL_BASE
#endif
#ifdef X64_BP_DBLN_BODY
    #undef X64_BP_DBLN_BODY
#endif
#ifdef X64_BP_MADD_BODY
    #undef X64_BP_MADD_BODY
#endif
#endif /* uECC_USE_BRAINPOOL_MONT */

#endif /* uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2) */
#endif /* _UECC_ASM_X64_P256_H_ */
