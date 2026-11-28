/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* X25519 (Curve25519 ECDH, RFC 7748) over F_p, p = 2^255 - 19.

   Field elements are represented in packed little-endian uECC_word_t arrays of
   uECC_X25519_WORDS = 32 / uECC_WORD_SIZE words, kept semi-reduced modulo
   2p = 2^256 - 38 throughout the Montgomery ladder and canonically reduced
   modulo p = 2^255 - 19 once at serialization. This reuses micro-ecc's
   256-bit uECC_vli_mult() / uECC_vli_square() kernels across all embedded
   architectures with constant-time 38 * hi folding (2^256 == 38 mod p). */

#ifndef _UECC_X25519_H_
#define _UECC_X25519_H_

#define uECC_X25519_WORDS (32 / uECC_WORD_SIZE)

/* ---- Little-endian RFC 7748 wire encoding (independent of uECC_VLI_NATIVE_LITTLE_ENDIAN) ---- */

static void fe25519_from_bytes(uECC_word_t *out, const uint8_t in[32]) {
    wordcount_t i;
#if (uECC_WORD_SIZE == 1)
    for (i = 0; i < 32; ++i) {
        out[i] = in[i];
    }
#elif (uECC_WORD_SIZE == 2)
    for (i = 0; i < 16; ++i) {
        const uint8_t *p = in + (unsigned)i * 2u;
        out[i] = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    }
#elif (uECC_WORD_SIZE == 4)
    for (i = 0; i < 8; ++i) {
        const uint8_t *p = in + (unsigned)i * 4u;
        out[i] = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
#else /* uECC_WORD_SIZE == 8 */
    for (i = 0; i < 4; ++i) {
        const uint8_t *p = in + (unsigned)i * 8u;
        out[i] = (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
                 ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
                 ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
                 ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
    }
#endif
    /* RFC 7748 Section 5: mask the most significant bit of u-coordinates. */
    out[uECC_X25519_WORDS - 1] &= (uECC_word_t)(HIGH_BIT_SET - 1u);
}

static void fe25519_to_bytes(uint8_t out[32], const uECC_word_t *in) {
    wordcount_t i;
#if (uECC_WORD_SIZE == 1)
    for (i = 0; i < 32; ++i) {
        out[i] = in[i];
    }
#elif (uECC_WORD_SIZE == 2)
    for (i = 0; i < 16; ++i) {
        uint16_t w = in[i];
        uint8_t *p = out + (unsigned)i * 2u;
        p[0] = (uint8_t)w;
        p[1] = (uint8_t)(w >> 8);
    }
#elif (uECC_WORD_SIZE == 4)
    for (i = 0; i < 8; ++i) {
        uint32_t w = in[i];
        uint8_t *p = out + (unsigned)i * 4u;
        p[0] = (uint8_t)w;
        p[1] = (uint8_t)(w >> 8);
        p[2] = (uint8_t)(w >> 16);
        p[3] = (uint8_t)(w >> 24);
    }
#else /* uECC_WORD_SIZE == 8 */
    for (i = 0; i < 4; ++i) {
        uint64_t w = in[i];
        uint8_t *p = out + (unsigned)i * 8u;
        p[0] = (uint8_t)w;
        p[1] = (uint8_t)(w >> 8);
        p[2] = (uint8_t)(w >> 16);
        p[3] = (uint8_t)(w >> 24);
        p[4] = (uint8_t)(w >> 32);
        p[5] = (uint8_t)(w >> 40);
        p[6] = (uint8_t)(w >> 48);
        p[7] = (uint8_t)(w >> 56);
    }
#endif
}

/* ---- Canonical reduction mod p = 2^255 - 19 (constant time, input in [0, 2^256 - 1]) ---- */

/* Constant-time helpers: bit (0 or 1) * K without invoking software multiply. */
#define FE25519_BIT_MASK(b) ((uECC_word_t)0 - (uECC_word_t)(b))
#define FE25519_MUL38_SMALL(x) ((uECC_word_t)(((x) << 5) + ((x) << 2) + ((x) << 1)))

uECC_NOINLINE static void fe25519_canonical(uECC_word_t *a) {
    uECC_word_t t[uECC_X25519_WORDS];
    uECC_word_t top = (uECC_word_t)(a[uECC_X25519_WORDS - 1] >> (uECC_WORD_BITS - 1));
    uECC_word_t carry = (uECC_word_t)(FE25519_BIT_MASK(top) & 19u);
    uECC_word_t mask;
    wordcount_t i;

    /* Fold bit 255 -> a in [0, 2^255 + 18] (no carry out of bit 255). */
    a[uECC_X25519_WORDS - 1] &= (uECC_word_t)(HIGH_BIT_SET - 1u);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(a[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        a[i] = sum;
    }

    /* t = a + 19; bit 255 of t is 1 iff a >= 2^255 - 19. */
    carry = 19u;
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(a[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        t[i] = sum;
    }
    mask = FE25519_BIT_MASK(t[uECC_X25519_WORDS - 1] >> (uECC_WORD_BITS - 1));
    uECC_BARRIER_G(mask);
    t[uECC_X25519_WORDS - 1] &= (uECC_word_t)(HIGH_BIT_SET - 1u);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        a[i] = (uECC_word_t)((a[i] & (uECC_word_t)~mask) | (t[i] & mask));
    }
}

/* ---- Constant-time conditional swap ---- */

#if uECC_X25519_ASM_FE && uECC_IS_ARM32_OR_THUMB2
uECC_NOINLINE static void fe25519_cswap(uint32_t *a, uint32_t *b, uint32_t swap) {
    register uint32_t *r0 __asm__("r0") = a;
    register uint32_t *r1 __asm__("r1") = b;
    register uint32_t r2 __asm__("r2") = swap;
    __asm__ volatile (
        ".syntax unified \n\t"
        "rsbs r2, r2, #0 \n\t"
        "ldm  r0, {r3-r6} \n\t"
        "ldm  r1, {r7-r10} \n\t"
        "eor  r11, r3, r7 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r3, r3, r11 \n\t"
        "eor  r7, r7, r11 \n\t"
        "eor  r11, r4, r8 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r4, r4, r11 \n\t"
        "eor  r8, r8, r11 \n\t"
        "eor  r11, r5, r9 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r5, r5, r11 \n\t"
        "eor  r9, r9, r11 \n\t"
        "eor  r11, r6, r10 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r6, r6, r11 \n\t"
        "eor  r10, r10, r11 \n\t"
        "stm  r0!, {r3-r6} \n\t"
        "stm  r1!, {r7-r10} \n\t"
        "ldm  r0, {r3-r6} \n\t"
        "ldm  r1, {r7-r10} \n\t"
        "eor  r11, r3, r7 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r3, r3, r11 \n\t"
        "eor  r7, r7, r11 \n\t"
        "eor  r11, r4, r8 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r4, r4, r11 \n\t"
        "eor  r8, r8, r11 \n\t"
        "eor  r11, r5, r9 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r5, r5, r11 \n\t"
        "eor  r9, r9, r11 \n\t"
        "eor  r11, r6, r10 \n\t"
        "and  r11, r11, r2 \n\t"
        "eor  r6, r6, r11 \n\t"
        "eor  r10, r10, r11 \n\t"
        "stm  r0, {r3-r6} \n\t"
        "stm  r1, {r7-r10} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
    );
}
#else
#if !uECC_X25519_X64_ASM
uECC_NOINLINE
#endif
static void fe25519_cswap(uECC_word_t *a, uECC_word_t *b, uECC_word_t swap) {
    uECC_word_t mask = (uECC_word_t)0 - swap;
    wordcount_t i;
    uECC_BARRIER_G(mask);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t diff = mask & (a[i] ^ b[i]);
        a[i] ^= diff;
        b[i] ^= diff;
    }
}
#endif

/* ============================================================================
   Field arithmetic modulo 2p = 2^256 - 38
   ============================================================================ */

#if uECC_X25519_X64_ASM

/* ---- Baseline x86-64 inline assembly F_{2^255-19} kernels (mulq/addq/adcq/cmovcq) ---- */

static void fe25519_add(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t r0 = a[0], r1 = a[1], r2 = a[2], r3 = a[3], c, k = 38u;
    __asm__ volatile (
        "addq %[b0], %[r0]\n\t"
        "adcq %[b1], %[r1]\n\t"
        "adcq %[b2], %[r2]\n\t"
        "adcq %[b3], %[r3]\n\t"
        "movq $0, %[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "addq %[c], %[r0]\n\t"
        "adcq $0, %[r1]\n\t"
        "adcq $0, %[r2]\n\t"
        "adcq $0, %[r3]\n\t"
        "movq $0, %[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "addq %[c], %[r0]\n\t"
        : [r0] "+&r"(r0), [r1] "+&r"(r1), [r2] "+&r"(r2), [r3] "+&r"(r3), [c] "=&r"(c)
        : [b0] "m"(b[0]), [b1] "m"(b[1]), [b2] "m"(b[2]), [b3] "m"(b[3]), [k] "r"(k)
        : "cc"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

static void fe25519_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t r0 = a[0], r1 = a[1], r2 = a[2], r3 = a[3], c, k = 38u;
    __asm__ volatile (
        "subq %[b0], %[r0]\n\t"
        "sbbq %[b1], %[r1]\n\t"
        "sbbq %[b2], %[r2]\n\t"
        "sbbq %[b3], %[r3]\n\t"
        "movq $0, %[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "subq %[c], %[r0]\n\t"
        "sbbq $0, %[r1]\n\t"
        "sbbq $0, %[r2]\n\t"
        "sbbq $0, %[r3]\n\t"
        "movq $0, %[c]\n\t"
        "cmovcq %[k], %[c]\n\t"
        "subq %[c], %[r0]\n\t"
        : [r0] "+&r"(r0), [r1] "+&r"(r1), [r2] "+&r"(r2), [r3] "+&r"(r3), [c] "=&r"(c)
        : [b0] "m"(b[0]), [b1] "m"(b[1]), [b2] "m"(b[2]), [b3] "m"(b[3]), [k] "r"(k)
        : "cc"
    );
    r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3;
}

uECC_NOINLINE static void fe25519_mul(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t s0, t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        "movq  0(%[a]), %%rax\n\t"
        "mulq  0(%[b])\n\t"
        "movq  %%rax, %[s0]\n\t"
        "movq  %%rdx, %[t1]\n\t"
        "movq  0(%[a]), %%rax\n\t"
        "mulq  8(%[b])\n\t"
        "xorq  %[t2], %[t2]\n\t"
        "addq  %%rax, %[t1]\n\t"
        "adcq  %%rdx, %[t2]\n\t"
        "movq  0(%[a]), %%rax\n\t"
        "mulq  16(%[b])\n\t"
        "xorq  %[t3], %[t3]\n\t"
        "addq  %%rax, %[t2]\n\t"
        "adcq  %%rdx, %[t3]\n\t"
        "movq  0(%[a]), %%rax\n\t"
        "mulq  24(%[b])\n\t"
        "xorq  %[t4], %[t4]\n\t"
        "addq  %%rax, %[t3]\n\t"
        "adcq  %%rdx, %[t4]\n\t"

        "movq  8(%[a]), %%rax\n\t"
        "mulq  0(%[b])\n\t"
        "movq  %%rax, %[c0]\n\t"
        "movq  %%rdx, %[c1]\n\t"
        "movq  8(%[a]), %%rax\n\t"
        "mulq  8(%[b])\n\t"
        "xorq  %[t5], %[t5]\n\t"
        "addq  %[c0], %[t1]\n\t"
        "adcq  %%rax, %[c1]\n\t"
        "adcq  %%rdx, %[t5]\n\t"
        "movq  8(%[a]), %%rax\n\t"
        "mulq  16(%[b])\n\t"
        "xorq  %[c0], %[c0]\n\t"
        "addq  %[c1], %[t2]\n\t"
        "adcq  %%rax, %[t5]\n\t"
        "adcq  %%rdx, %[c0]\n\t"
        "movq  8(%[a]), %%rax\n\t"
        "mulq  24(%[b])\n\t"
        "xorq  %[c1], %[c1]\n\t"
        "addq  %[t5], %[t3]\n\t"
        "adcq  %%rax, %[c0]\n\t"
        "adcq  %%rdx, %[c1]\n\t"
        "addq  %[c0], %[t4]\n\t"
        "adcq  $0, %[c1]\n\t"
        "movq  %[c1], %[t5]\n\t"

        "movq  16(%[a]), %%rax\n\t"
        "mulq  0(%[b])\n\t"
        "movq  %%rax, %[c0]\n\t"
        "movq  %%rdx, %[c1]\n\t"
        "movq  16(%[a]), %%rax\n\t"
        "mulq  8(%[b])\n\t"
        "xorq  %[t6], %[t6]\n\t"
        "addq  %[c0], %[t2]\n\t"
        "adcq  %%rax, %[c1]\n\t"
        "adcq  %%rdx, %[t6]\n\t"
        "movq  16(%[a]), %%rax\n\t"
        "mulq  16(%[b])\n\t"
        "xorq  %[c0], %[c0]\n\t"
        "addq  %[c1], %[t3]\n\t"
        "adcq  %%rax, %[t6]\n\t"
        "adcq  %%rdx, %[c0]\n\t"
        "movq  16(%[a]), %%rax\n\t"
        "mulq  24(%[b])\n\t"
        "xorq  %[c1], %[c1]\n\t"
        "addq  %[t6], %[t4]\n\t"
        "adcq  %%rax, %[c0]\n\t"
        "adcq  %%rdx, %[c1]\n\t"
        "addq  %[c0], %[t5]\n\t"
        "adcq  $0, %[c1]\n\t"
        "movq  %[c1], %[t6]\n\t"

        "movq  24(%[a]), %%rax\n\t"
        "mulq  0(%[b])\n\t"
        "movq  %%rax, %[c0]\n\t"
        "movq  %%rdx, %[c1]\n\t"
        "movq  24(%[a]), %%rax\n\t"
        "mulq  8(%[b])\n\t"
        "xorq  %[t7], %[t7]\n\t"
        "addq  %[c0], %[t3]\n\t"
        "adcq  %%rax, %[c1]\n\t"
        "adcq  %%rdx, %[t7]\n\t"
        "movq  24(%[a]), %%rax\n\t"
        "mulq  16(%[b])\n\t"
        "xorq  %[c0], %[c0]\n\t"
        "addq  %[c1], %[t4]\n\t"
        "adcq  %%rax, %[t7]\n\t"
        "adcq  %%rdx, %[c0]\n\t"
        "movq  24(%[a]), %%rax\n\t"
        "mulq  24(%[b])\n\t"
        "xorq  %[c1], %[c1]\n\t"
        "addq  %[t7], %[t5]\n\t"
        "adcq  %%rax, %[c0]\n\t"
        "adcq  %%rdx, %[c1]\n\t"
        "addq  %[c0], %[t6]\n\t"
        "adcq  $0, %[c1]\n\t"
        "movq  %[c1], %[t7]\n\t"

        /* Reduce mod 2^256 - 38: (s0, t1, t2, t3) += 38 * (t4, t5, t6, t7) -> (t4, t1, t2, t3) */
        "movq  $38, %[c0]\n\t"
        "movq  %[t4], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "movq  %[s0], %[t4]\n\t"
        "movq  %%rdx, %[c1]\n\t"
        "addq  %%rax, %[t4]\n\t"
        "adcq  $0, %[c1]\n\t"
        "movq  %[t5], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "xorq  %[t5], %[t5]\n\t"
        "addq  %[c1], %[t1]\n\t"
        "adcq  $0, %[t5]\n\t"
        "addq  %%rax, %[t1]\n\t"
        "adcq  %%rdx, %[t5]\n\t"
        "movq  %[t6], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "xorq  %[t6], %[t6]\n\t"
        "addq  %[t5], %[t2]\n\t"
        "adcq  $0, %[t6]\n\t"
        "addq  %%rax, %[t2]\n\t"
        "adcq  %%rdx, %[t6]\n\t"
        "movq  %[t7], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "addq  %[t6], %[t3]\n\t"
        "adcq  $0, %%rdx\n\t"
        "addq  %%rax, %[t3]\n\t"
        "adcq  $0, %%rdx\n\t"

        "imulq $38, %%rdx, %%rax\n\t"
        "addq  %%rax, %[t4]\n\t"
        "adcq  $0, %[t1]\n\t"
        "adcq  $0, %[t2]\n\t"
        "adcq  $0, %[t3]\n\t"
        "movq  $0, %%rax\n\t"
        "cmovcq %[c0], %%rax\n\t"
        "addq  %%rax, %[t4]\n\t"
        : [s0] "=&m"(s0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(a), [b] "r"(b)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t4; r[1] = t1; r[2] = t2; r[3] = t3;
}

#if uECC_SQUARE_FUNC
uECC_NOINLINE static void fe25519_sq(uint64_t *r, const uint64_t *a) {
    uint64_t s0, t1, t2, t3, t4, t5, t6, t7, c0, c1;
    __asm__ volatile (
        "movq  0(%[a]), %%rax\n\t"
        "mulq  8(%[a])\n\t"
        "movq  %%rax, %[t1]\n\t"
        "movq  %%rdx, %[t2]\n\t"
        "movq  0(%[a]), %%rax\n\t"
        "mulq  16(%[a])\n\t"
        "xorq  %[t3], %[t3]\n\t"
        "addq  %%rax, %[t2]\n\t"
        "adcq  %%rdx, %[t3]\n\t"
        "movq  0(%[a]), %%rax\n\t"
        "mulq  24(%[a])\n\t"
        "xorq  %[t4], %[t4]\n\t"
        "addq  %%rax, %[t3]\n\t"
        "adcq  %%rdx, %[t4]\n\t"

        "movq  8(%[a]), %%rax\n\t"
        "mulq  16(%[a])\n\t"
        "movq  %%rax, %[c0]\n\t"
        "movq  %%rdx, %[c1]\n\t"
        "movq  8(%[a]), %%rax\n\t"
        "mulq  24(%[a])\n\t"
        "xorq  %[t5], %[t5]\n\t"
        "addq  %[c0], %[t3]\n\t"
        "adcq  %%rax, %[c1]\n\t"
        "adcq  %%rdx, %[t5]\n\t"
        "addq  %[c1], %[t4]\n\t"
        "adcq  $0, %[t5]\n\t"

        "movq  16(%[a]), %%rax\n\t"
        "mulq  24(%[a])\n\t"
        "xorq  %[t6], %[t6]\n\t"
        "addq  %%rax, %[t5]\n\t"
        "adcq  %%rdx, %[t6]\n\t"

        "xorq  %[t7], %[t7]\n\t"
        "addq  %[t1], %[t1]\n\t"
        "adcq  %[t2], %[t2]\n\t"
        "adcq  %[t3], %[t3]\n\t"
        "adcq  %[t4], %[t4]\n\t"
        "adcq  %[t5], %[t5]\n\t"
        "adcq  %[t6], %[t6]\n\t"
        "adcq  $0, %[t7]\n\t"

        "movq  0(%[a]), %%rax\n\t"
        "mulq  %%rax\n\t"
        "movq  %%rax, %[s0]\n\t"
        "movq  %%rdx, %[c0]\n\t"
        "movq  8(%[a]), %%rax\n\t"
        "mulq  %%rax\n\t"
        "addq  %[c0], %[t1]\n\t"
        "adcq  %%rax, %[t2]\n\t"
        "adcq  %%rdx, %[t3]\n\t"
        "movq  $0, %[c0]\n\t"
        "adcq  $0, %[c0]\n\t"

        "movq  16(%[a]), %%rax\n\t"
        "mulq  %%rax\n\t"
        "addq  %[c0], %[t4]\n\t"
        "adcq  $0, %[t5]\n\t"
        "adcq  $0, %[t6]\n\t"
        "adcq  $0, %[t7]\n\t"
        "addq  %%rax, %[t4]\n\t"
        "adcq  %%rdx, %[t5]\n\t"
        "movq  $0, %[c1]\n\t"
        "adcq  $0, %[c1]\n\t"
        "movq  24(%[a]), %%rax\n\t"
        "mulq  %%rax\n\t"
        "addq  %[c1], %[t6]\n\t"
        "adcq  $0, %[t7]\n\t"
        "addq  %%rax, %[t6]\n\t"
        "adcq  %%rdx, %[t7]\n\t"

        "movq  $38, %[c0]\n\t"
        "movq  %[t4], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "movq  %[s0], %[t4]\n\t"
        "movq  %%rdx, %[c1]\n\t"
        "addq  %%rax, %[t4]\n\t"
        "adcq  $0, %[c1]\n\t"
        "movq  %[t5], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "xorq  %[t5], %[t5]\n\t"
        "addq  %[c1], %[t1]\n\t"
        "adcq  $0, %[t5]\n\t"
        "addq  %%rax, %[t1]\n\t"
        "adcq  %%rdx, %[t5]\n\t"
        "movq  %[t6], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "xorq  %[t6], %[t6]\n\t"
        "addq  %[t5], %[t2]\n\t"
        "adcq  $0, %[t6]\n\t"
        "addq  %%rax, %[t2]\n\t"
        "adcq  %%rdx, %[t6]\n\t"
        "movq  %[t7], %%rax\n\t"
        "mulq  %[c0]\n\t"
        "addq  %[t6], %[t3]\n\t"
        "adcq  $0, %%rdx\n\t"
        "addq  %%rax, %[t3]\n\t"
        "adcq  $0, %%rdx\n\t"

        "imulq $38, %%rdx, %%rax\n\t"
        "addq  %%rax, %[t4]\n\t"
        "adcq  $0, %[t1]\n\t"
        "adcq  $0, %[t2]\n\t"
        "adcq  $0, %[t3]\n\t"
        "movq  $0, %%rax\n\t"
        "cmovcq %[c0], %%rax\n\t"
        "addq  %%rax, %[t4]\n\t"
        : [s0] "=&m"(s0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [t4] "=&r"(t4), [t5] "=&r"(t5), [t6] "=&r"(t6), [t7] "=&r"(t7),
          [c0] "=&r"(c0), [c1] "=&r"(c1)
        : [a] "r"(a)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t4; r[1] = t1; r[2] = t2; r[3] = t3;
}
#else
uECC_NOINLINE static void fe25519_sq(uint64_t *r, const uint64_t *a) {
    fe25519_mul(r, a, a);
}
#endif

static void fe25519_mul_small(uint64_t *r, const uint64_t *a, uint64_t k) {
    uint64_t t0, t1, t2, t3;
    __asm__ volatile (
        "movq  0(%[a]), %%rax\n\t"
        "mulq  %[k]\n\t"
        "movq  %%rax, %[t0]\n\t"
        "movq  %%rdx, %[t1]\n\t"
        "movq  8(%[a]), %%rax\n\t"
        "mulq  %[k]\n\t"
        "xorq  %[t2], %[t2]\n\t"
        "addq  %%rax, %[t1]\n\t"
        "adcq  %%rdx, %[t2]\n\t"
        "movq  16(%[a]), %%rax\n\t"
        "mulq  %[k]\n\t"
        "xorq  %[t3], %[t3]\n\t"
        "addq  %%rax, %[t2]\n\t"
        "adcq  %%rdx, %[t3]\n\t"
        "movq  24(%[a]), %%rax\n\t"
        "mulq  %[k]\n\t"
        "addq  %%rax, %[t3]\n\t"
        "adcq  $0, %%rdx\n\t"
        "imulq $38, %%rdx, %%rax\n\t"
        "addq  %%rax, %[t0]\n\t"
        "adcq  $0, %[t1]\n\t"
        "adcq  $0, %[t2]\n\t"
        "adcq  $0, %[t3]\n\t"
        "movq  $0, %%rax\n\t"
        "movq  $38, %%rdx\n\t"
        "cmovcq %%rdx, %%rax\n\t"
        "addq  %%rax, %[t0]\n\t"
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3)
        : [a] "r"(a), [k] "r"(k)
        : "rax", "rdx", "cc", "memory"
    );
    r[0] = t0; r[1] = t1; r[2] = t2; r[3] = t3;
}

#define fe25519_mul121665(r, a) fe25519_mul_small((r), (a), 121665ull)
#define fe25519_mul9(r, a)      fe25519_mul_small((r), (a), 9ull)

#elif (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 && (uECC_OPTIMIZATION_LEVEL >= 1)

/* ---- Fast unrolled 4x64 uECC_dword_t kernels for 64-bit hosts (x86-64 / ARM64) ---- */

uECC_NOINLINE static void fe25519_add(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uECC_dword_t t;
    uint64_t r0, r1, r2, r3, c;
    t = (uECC_dword_t)a[0] + b[0]; r0 = (uint64_t)t;
    t = (t >> 64) + a[1] + b[1];   r1 = (uint64_t)t;
    t = (t >> 64) + a[2] + b[2];   r2 = (uint64_t)t;
    t = (t >> 64) + a[3] + b[3];   r3 = (uint64_t)t;
    c = (uint64_t)(t >> 64) * 38u;
    t = (uECC_dword_t)r0 + c; r0 = (uint64_t)t;
    t = (t >> 64) + r1;       r1 = (uint64_t)t;
    t = (t >> 64) + r2;       r2 = (uint64_t)t;
    t = (t >> 64) + r3;       r3 = (uint64_t)t;
    r[0] = r0 + (uint64_t)(t >> 64) * 38u;
    r[1] = r1;
    r[2] = r2;
    r[3] = r3;
}

uECC_NOINLINE static void fe25519_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uECC_dword_t t;
    uint64_t r0, r1, r2, r3, bw;
    t = (uECC_dword_t)a[0] - b[0]; r0 = (uint64_t)t;
    t = (uECC_dword_t)a[1] - b[1] - ((uint64_t)(t >> 64) & 1u); r1 = (uint64_t)t;
    t = (uECC_dword_t)a[2] - b[2] - ((uint64_t)(t >> 64) & 1u); r2 = (uint64_t)t;
    t = (uECC_dword_t)a[3] - b[3] - ((uint64_t)(t >> 64) & 1u); r3 = (uint64_t)t;
    bw = ((uint64_t)(t >> 64) & 1u) * 38u;
    t = (uECC_dword_t)r0 - bw; r0 = (uint64_t)t;
    t = (uECC_dword_t)r1 - ((uint64_t)(t >> 64) & 1u); r1 = (uint64_t)t;
    t = (uECC_dword_t)r2 - ((uint64_t)(t >> 64) & 1u); r2 = (uint64_t)t;
    t = (uECC_dword_t)r3 - ((uint64_t)(t >> 64) & 1u); r3 = (uint64_t)t;
    r[0] = r0 - ((uint64_t)(t >> 64) & 1u) * 38u;
    r[1] = r1;
    r[2] = r2;
    r[3] = r3;
}

uECC_NOINLINE static void fe25519_mul(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];
    uint64_t p0, p1, p2, p3, p4, p5, p6, p7;
    uECC_dword_t t;

    t = (uECC_dword_t)a0 * b0;                   p0 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a1 * b0;       p1 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a2 * b0;       p2 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a3 * b0;       p3 = (uint64_t)t; p4 = (uint64_t)(t >> 64);

    t = (uECC_dword_t)p1 + (uECC_dword_t)a0 * b1; p1 = (uint64_t)t;
    t = (t >> 64) + p2 + (uECC_dword_t)a1 * b1;   p2 = (uint64_t)t;
    t = (t >> 64) + p3 + (uECC_dword_t)a2 * b1;   p3 = (uint64_t)t;
    t = (t >> 64) + p4 + (uECC_dword_t)a3 * b1;   p4 = (uint64_t)t; p5 = (uint64_t)(t >> 64);

    t = (uECC_dword_t)p2 + (uECC_dword_t)a0 * b2; p2 = (uint64_t)t;
    t = (t >> 64) + p3 + (uECC_dword_t)a1 * b2;   p3 = (uint64_t)t;
    t = (t >> 64) + p4 + (uECC_dword_t)a2 * b2;   p4 = (uint64_t)t;
    t = (t >> 64) + p5 + (uECC_dword_t)a3 * b2;   p5 = (uint64_t)t; p6 = (uint64_t)(t >> 64);

    t = (uECC_dword_t)p3 + (uECC_dword_t)a0 * b3; p3 = (uint64_t)t;
    t = (t >> 64) + p4 + (uECC_dword_t)a1 * b3;   p4 = (uint64_t)t;
    t = (t >> 64) + p5 + (uECC_dword_t)a2 * b3;   p5 = (uint64_t)t;
    t = (t >> 64) + p6 + (uECC_dword_t)a3 * b3;   p6 = (uint64_t)t; p7 = (uint64_t)(t >> 64);

    t = (uECC_dword_t)p0 + (uECC_dword_t)p4 * 38u; p0 = (uint64_t)t;
    t = (t >> 64) + p1 + (uECC_dword_t)p5 * 38u;   p1 = (uint64_t)t;
    t = (t >> 64) + p2 + (uECC_dword_t)p6 * 38u;   p2 = (uint64_t)t;
    t = (t >> 64) + p3 + (uECC_dword_t)p7 * 38u;   p3 = (uint64_t)t;

    t = (uECC_dword_t)p0 + (uint64_t)(t >> 64) * 38u; p0 = (uint64_t)t;
    t = (t >> 64) + p1; p1 = (uint64_t)t;
    t = (t >> 64) + p2; p2 = (uint64_t)t;
    t = (t >> 64) + p3; p3 = (uint64_t)t;

    r[0] = p0 + (uint64_t)(t >> 64) * 38u;
    r[1] = p1;
    r[2] = p2;
    r[3] = p3;
}

#if uECC_SQUARE_FUNC
uECC_NOINLINE static void fe25519_sq(uint64_t *r, const uint64_t *a) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t p0, p1, p2, p3, p4, p5, p6, p7;
    uECC_dword_t t;

    /* Off-diagonal products */
    t = (uECC_dword_t)a0 * a1;                 p1 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a0 * a2;     p2 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a0 * a3;     p3 = (uint64_t)t; p4 = (uint64_t)(t >> 64);

    t = (uECC_dword_t)p3 + (uECC_dword_t)a1 * a2; p3 = (uint64_t)t;
    t = (t >> 64) + p4 + (uECC_dword_t)a1 * a3;   p4 = (uint64_t)t; p5 = (uint64_t)(t >> 64);

    t = (uECC_dword_t)p5 + (uECC_dword_t)a2 * a3; p5 = (uint64_t)t; p6 = (uint64_t)(t >> 64);

    /* Double off-diagonal terms */
    p7 = p6 >> 63;
    p6 = (p6 << 1) | (p5 >> 63);
    p5 = (p5 << 1) | (p4 >> 63);
    p4 = (p4 << 1) | (p3 >> 63);
    p3 = (p3 << 1) | (p2 >> 63);
    p2 = (p2 << 1) | (p1 >> 63);
    p1 = p1 << 1;

    /* Add diagonal squares */
    t = (uECC_dword_t)a0 * a0;                    p0 = (uint64_t)t;
    t = (t >> 64) + p1;                           p1 = (uint64_t)t;
    t = (t >> 64) + p2 + (uECC_dword_t)a1 * a1;   p2 = (uint64_t)t;
    t = (t >> 64) + p3;                           p3 = (uint64_t)t;
    t = (t >> 64) + p4 + (uECC_dword_t)a2 * a2;   p4 = (uint64_t)t;
    t = (t >> 64) + p5;                           p5 = (uint64_t)t;
    t = (t >> 64) + p6 + (uECC_dword_t)a3 * a3;   p6 = (uint64_t)t;
    p7 += (uint64_t)(t >> 64);

    /* Reduce mod 2^256 - 38 */
    t = (uECC_dword_t)p0 + (uECC_dword_t)p4 * 38u; p0 = (uint64_t)t;
    t = (t >> 64) + p1 + (uECC_dword_t)p5 * 38u;   p1 = (uint64_t)t;
    t = (t >> 64) + p2 + (uECC_dword_t)p6 * 38u;   p2 = (uint64_t)t;
    t = (t >> 64) + p3 + (uECC_dword_t)p7 * 38u;   p3 = (uint64_t)t;

    t = (uECC_dword_t)p0 + (uint64_t)(t >> 64) * 38u; p0 = (uint64_t)t;
    t = (t >> 64) + p1; p1 = (uint64_t)t;
    t = (t >> 64) + p2; p2 = (uint64_t)t;
    t = (t >> 64) + p3; p3 = (uint64_t)t;

    r[0] = p0 + (uint64_t)(t >> 64) * 38u;
    r[1] = p1;
    r[2] = p2;
    r[3] = p3;
}
#else
uECC_NOINLINE static void fe25519_sq(uint64_t *r, const uint64_t *a) {
    fe25519_mul(r, a, a);
}
#endif

uECC_NOINLINE static void fe25519_mul_small(uint64_t *r, const uint64_t *a, uint32_t k) {
    uECC_dword_t t;
    uint64_t r0, r1, r2, r3;
    t = (uECC_dword_t)a[0] * k;          r0 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a[1] * k; r1 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a[2] * k; r2 = (uint64_t)t;
    t = (t >> 64) + (uECC_dword_t)a[3] * k; r3 = (uint64_t)t;
    t = (uECC_dword_t)r0 + (uint64_t)(t >> 64) * 38u; r0 = (uint64_t)t;
    t = (t >> 64) + r1; r1 = (uint64_t)t;
    t = (t >> 64) + r2; r2 = (uint64_t)t;
    t = (t >> 64) + r3; r3 = (uint64_t)t;
    r[0] = r0 + (uint64_t)(t >> 64) * 38u;
    r[1] = r1;
    r[2] = r2;
    r[3] = r3;
}

#define fe25519_mul121665(r, a) fe25519_mul_small((r), (a), 121665u)
#define fe25519_mul9(r, a)      fe25519_mul_small((r), (a), 9u)

#else /* Non-64-bit-int128 path (all embedded architectures + L0 + no-int128) */

/* ---- fe25519_add / fe25519_sub ---- */

#if uECC_X25519_ASM_FE && uECC_IS_ARM32_OR_THUMB2

uECC_NOINLINE static void fe25519_add(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    register uint32_t *r0 __asm__("r0") = r;
    register const uint32_t *r1 __asm__("r1") = a;
    register const uint32_t *r2 __asm__("r2") = b;
    __asm__ volatile (
        ".syntax unified \n\t"
        "ldm r1, {r3-r10} \n\t"
        "ldr r11, [r2, #0] \n\t"
        "adds r3, r3, r11 \n\t"
        "ldr r11, [r2, #4] \n\t"
        "adcs r4, r4, r11 \n\t"
        "ldr r11, [r2, #8] \n\t"
        "adcs r5, r5, r11 \n\t"
        "ldr r11, [r2, #12] \n\t"
        "adcs r6, r6, r11 \n\t"
        "ldr r11, [r2, #16] \n\t"
        "adcs r7, r7, r11 \n\t"
        "ldr r11, [r2, #20] \n\t"
        "adcs r8, r8, r11 \n\t"
        "ldr r11, [r2, #24] \n\t"
        "adcs r9, r9, r11 \n\t"
        "ldr r11, [r2, #28] \n\t"
        "adcs r10, r10, r11 \n\t"
        "sbc r12, r12, r12 \n\t"
        "mov r11, #38 \n\t"
        "bic r12, r11, r12 \n\t"
        "adds r3, r3, r12 \n\t"
        "adcs r4, r4, #0 \n\t"
        "adcs r5, r5, #0 \n\t"
        "adcs r6, r6, #0 \n\t"
        "adcs r7, r7, #0 \n\t"
        "adcs r8, r8, #0 \n\t"
        "adcs r9, r9, #0 \n\t"
        "adcs r10, r10, #0 \n\t"
        "sbc r12, r12, r12 \n\t"
        "bic r12, r11, r12 \n\t"
        "add r3, r3, r12 \n\t"
        "stm r0, {r3-r10} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
}

uECC_NOINLINE static void fe25519_sub(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    register uint32_t *r0 __asm__("r0") = r;
    register const uint32_t *r1 __asm__("r1") = a;
    register const uint32_t *r2 __asm__("r2") = b;
    __asm__ volatile (
        ".syntax unified \n\t"
        "ldm r1, {r3-r10} \n\t"
        "ldr r11, [r2, #0] \n\t"
        "subs r3, r3, r11 \n\t"
        "ldr r11, [r2, #4] \n\t"
        "sbcs r4, r4, r11 \n\t"
        "ldr r11, [r2, #8] \n\t"
        "sbcs r5, r5, r11 \n\t"
        "ldr r11, [r2, #12] \n\t"
        "sbcs r6, r6, r11 \n\t"
        "ldr r11, [r2, #16] \n\t"
        "sbcs r7, r7, r11 \n\t"
        "ldr r11, [r2, #20] \n\t"
        "sbcs r8, r8, r11 \n\t"
        "ldr r11, [r2, #24] \n\t"
        "sbcs r9, r9, r11 \n\t"
        "ldr r11, [r2, #28] \n\t"
        "sbcs r10, r10, r11 \n\t"
        "sbc r12, r12, r12 \n\t"
        "and r12, r12, #38 \n\t"
        "subs r3, r3, r12 \n\t"
        "sbcs r4, r4, #0 \n\t"
        "sbcs r5, r5, #0 \n\t"
        "sbcs r6, r6, #0 \n\t"
        "sbcs r7, r7, #0 \n\t"
        "sbcs r8, r8, #0 \n\t"
        "sbcs r9, r9, #0 \n\t"
        "sbcs r10, r10, #0 \n\t"
        "sbc r12, r12, r12 \n\t"
        "and r12, r12, #38 \n\t"
        "sub r3, r3, r12 \n\t"
        "stm r0, {r3-r10} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
}

#else /* Portable C fe25519_add / fe25519_sub */

uECC_NOINLINE static void fe25519_add(uECC_word_t *r, const uECC_word_t *a, const uECC_word_t *b) {
    uECC_word_t c = uECC_vli_add(r, a, b, uECC_X25519_WORDS);
    uECC_word_t carry = (uECC_word_t)(FE25519_BIT_MASK(c) & 38u);
    wordcount_t i;
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(r[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        r[i] = sum;
    }
    r[0] = (uECC_word_t)(r[0] + (uECC_word_t)(FE25519_BIT_MASK(carry) & 38u));
}

uECC_NOINLINE static void fe25519_sub(uECC_word_t *r, const uECC_word_t *a, const uECC_word_t *b) {
    uECC_word_t bw = uECC_vli_sub(r, a, b, uECC_X25519_WORDS);
    uECC_word_t borrow = (uECC_word_t)(FE25519_BIT_MASK(bw) & 38u);
    wordcount_t i;
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t v = r[i];
        uECC_word_t next_bw = (uECC_word_t)uECC_WORD_LT(v, borrow);
        r[i] = (uECC_word_t)(v - borrow);
        borrow = next_bw;
    }
    r[0] = (uECC_word_t)(r[0] - (uECC_word_t)(FE25519_BIT_MASK(borrow) & 38u));
}

#endif /* fe25519_add / fe25519_sub */

/* ---- fe25519_reduce512(result, product): result = (lo + 38 * hi) mod (2^256 - 38) ---- */

#if !uECC_X25519_ARM_FUSED
#if uECC_X25519_ASM_FE && uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL

uECC_NOINLINE static void fe25519_reduce512(uint32_t *result, uint32_t *product) {
    register uint32_t *r0 __asm__("r0") = result;
    register uint32_t *r1 __asm__("r1") = product;
    __asm__ volatile (
        ".syntax unified \n\t"
        "ldm r1!, {r2-r9} \n\t"
        "mov r10, #38 \n\t"
        "mov r11, #0 \n\t"
        "ldr r12, [r1, #0] \n\t"
        "umaal r2, r11, r12, r10 \n\t"
        "ldr r12, [r1, #4] \n\t"
        "umaal r3, r11, r12, r10 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "umaal r4, r11, r12, r10 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "umaal r5, r11, r12, r10 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "umaal r6, r11, r12, r10 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "umaal r7, r11, r12, r10 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "umaal r8, r11, r12, r10 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "umaal r9, r11, r12, r10 \n\t"
        "mul r11, r11, r10 \n\t"
        "adds r2, r2, r11 \n\t"
        "adcs r3, r3, #0 \n\t"
        "adcs r4, r4, #0 \n\t"
        "adcs r5, r5, #0 \n\t"
        "adcs r6, r6, #0 \n\t"
        "adcs r7, r7, #0 \n\t"
        "adcs r8, r8, #0 \n\t"
        "adcs r9, r9, #0 \n\t"
        "mov r12, #0 \n\t"
        "adc r12, r12, #0 \n\t"
        "mla r2, r12, r10, r2 \n\t"
        "stm r0, {r2-r9} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1)
        :
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && uECC_IS_ARM32_OR_THUMB2

uECC_NOINLINE static void fe25519_reduce512(uint32_t *result, uint32_t *product) {
    register uint32_t *r0 __asm__("r0") = result;
    register uint32_t *r1 __asm__("r1") = product;
    __asm__ volatile (
        ".syntax unified \n\t"
        "ldm r1!, {r2-r9} \n\t"
        "mov r10, #38 \n\t"
        "ldr r12, [r1, #0] \n\t"
        "mov r11, #0 \n\t"
        "umlal r2, r11, r12, r10 \n\t"
        "ldr r12, [r1, #4] \n\t"
        "adds r3, r3, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r3, r11, r12, r10 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "adcs r4, r4, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r4, r11, r12, r10 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "adcs r5, r5, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r5, r11, r12, r10 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "adcs r6, r6, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r6, r11, r12, r10 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "adcs r7, r7, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r7, r11, r12, r10 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "adcs r8, r8, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r8, r11, r12, r10 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "adcs r9, r9, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r9, r11, r12, r10 \n\t"
        "adc r11, r11, #0 \n\t"
        "mul r11, r11, r10 \n\t"
        "adds r2, r2, r11 \n\t"
        "adcs r3, r3, #0 \n\t"
        "adcs r4, r4, #0 \n\t"
        "adcs r5, r5, #0 \n\t"
        "adcs r6, r6, #0 \n\t"
        "adcs r7, r7, #0 \n\t"
        "adcs r8, r8, #0 \n\t"
        "adcs r9, r9, #0 \n\t"
        "mov r12, #0 \n\t"
        "adc r12, r12, #0 \n\t"
        "mla r2, r12, r10, r2 \n\t"
        "stm r0, {r2-r9} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1)
        :
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && uECC_IS_ARM_THUMB

uECC_NOINLINE static void fe25519_reduce512(uint32_t *result, uint32_t *product) {
    register uint32_t *r0 __asm__("r0") = result;
    register uint32_t *r1 __asm__("r1") = product;
    __asm__ volatile (
        ".syntax unified \n\t"
        "movs r2, #0 \n\t"
        "movs r3, #38 \n\t"
        "movs r4, #0 \n\t"
        "movs r5, #32 \n\t"
        "adds r5, r5, r1 \n\t"
        "mov r9, r5 \n\t"
        "1: \n\t"
        "ldr r6, [r1, #32] \n\t"
        "uxth r5, r6 \n\t"
        "lsrs r6, r6, #16 \n\t"
        "muls r5, r3, r5 \n\t"
        "muls r6, r3, r6 \n\t"
        "lsls r7, r6, #16 \n\t"
        "lsrs r6, r6, #16 \n\t"
        "adds r5, r5, r7 \n\t"
        "adcs r6, r4 \n\t"
        "adds r5, r5, r2 \n\t"
        "adcs r6, r4 \n\t"
        "ldr r7, [r1, #0] \n\t"
        "adds r5, r5, r7 \n\t"
        "adcs r6, r4 \n\t"
        "stmia r0!, {r5} \n\t"
        "movs r2, r6 \n\t"
        "adds r1, #4 \n\t"
        "cmp r1, r9 \n\t"
        "bne 1b \n\t"
        /* Fold carry * 38 (<= 1444) into result[0..7] without clobbering C. */
        "subs r0, #32 \n\t"
        "muls r2, r3, r2 \n\t"
        "mov r9, r0 \n\t"
        "movs r1, r0 \n\t"
        "ldmia r0!, {r5, r6, r7} \n\t"
        "adds r5, r5, r2 \n\t"
        "adcs r6, r4 \n\t"
        "adcs r7, r4 \n\t"
        "stmia r1!, {r5, r6, r7} \n\t"
        "ldmia r0!, {r5, r6, r7} \n\t"
        "adcs r5, r4 \n\t"
        "adcs r6, r4 \n\t"
        "adcs r7, r4 \n\t"
        "stmia r1!, {r5, r6, r7} \n\t"
        "ldmia r0!, {r5, r6} \n\t"
        "adcs r5, r4 \n\t"
        "adcs r6, r4 \n\t"
        "stmia r1!, {r5, r6} \n\t"
        "movs r2, #0 \n\t"
        "adcs r2, r4 \n\t"
        "muls r2, r3, r2 \n\t"
        "mov r0, r9 \n\t"
        "ldr r5, [r0, #0] \n\t"
        "adds r5, r5, r2 \n\t"
        "str r5, [r0, #0] \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1)
        :
        : "r2", "r3", "r4", "r5", "r6", "r7", "r9", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && (uECC_PLATFORM == uECC_avr) && defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__)

uECC_NOINLINE static void fe25519_reduce512(uint8_t *result, uint8_t *product) {
    uint8_t *r = result;
    uint8_t *p = product;
    __asm__ volatile (
        "mov r21, r1 \n\t"
        "ldi r22, 38 \n\t"
        "ldi r23, 32 \n\t"
        "clr r20 \n\t"
        "1: \n\t"
        "ldd r19, Z+32 \n\t"
        "ld  r18, Z+ \n\t"
        "mul r19, r22 \n\t"
        "add r18, r20 \n\t"
        "adc r1, r21 \n\t"
        "add r18, r0 \n\t"
        "adc r1, r21 \n\t"
        "mov r20, r1 \n\t"
        "st  X+, r18 \n\t"
        "dec r23 \n\t"
        "brne 1b \n\t"
        "sbiw r26, 32 \n\t"
        "mul r20, r22 \n\t"
        "ld  r18, X \n\t"
        "add r18, r0 \n\t"
        "st  X+, r18 \n\t"
        "ld  r18, X \n\t"
        "adc r18, r1 \n\t"
        "st  X+, r18 \n\t"
        "ldi r23, 30 \n\t"
        "2: \n\t"
        "ld  r18, X \n\t"
        "adc r18, r21 \n\t"
        "st  X+, r18 \n\t"
        "dec r23 \n\t"
        "brne 2b \n\t"
        "sbc r20, r20 \n\t"
        "and r20, r22 \n\t"
        "sbiw r26, 32 \n\t"
        "ld  r18, X \n\t"
        "add r18, r20 \n\t"
        "st  X+, r18 \n\t"
        "ld  r18, X \n\t"
        "adc r18, r21 \n\t"
        "st  X, r18 \n\t"
        "clr r1 \n\t"
        : "+x" (r), "+z" (p)
        :
        : "r0", "r18", "r19", "r20", "r21", "r22", "r23", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)

uECC_NOINLINE static void fe25519_reduce512(uint16_t *result, uint16_t *product) {
    register uint16_t *r12 __asm__("r12") = result;
    register uint16_t *r13 __asm__("r13") = product;
    __asm__ volatile (
#if uECC_MSP430_DISABLE_INTERRUPTS
        "push r2 \n\t"
        "dint \n\t"
        "nop \n\t"
#endif
        "mov #38, " uECC_MSP430_MPY " \n\t"
        "mov #0, r14 \n\t"
        "mov #16, r11 \n\t"
        "1: \n\t"
        "mov 32(r13), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "mov @r13+, r15 \n\t"
        "add r14, r15 \n\t"
        "mov #0, r14 \n\t"
        "adc r14 \n\t"
        "add " uECC_MSP430_RESLO ", r15 \n\t"
        "addc " uECC_MSP430_RESHI ", r14 \n\t"
        "mov r15, 0(r12) \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec r11 \n\t"
        "jnz 1b \n\t"
        /* Fold carry * 38 (<= 1444) into result[0..15] without clobbering C. */
        uECC_MSP430_SUBA " #32, r12 \n\t"
        "mov r14, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "add " uECC_MSP430_RESLO ", 0(r12) \n\t"
        "addc #0, 2(r12) \n\t"
        "addc #0, 4(r12) \n\t"
        "addc #0, 6(r12) \n\t"
        "addc #0, 8(r12) \n\t"
        "addc #0, 10(r12) \n\t"
        "addc #0, 12(r12) \n\t"
        "addc #0, 14(r12) \n\t"
        "addc #0, 16(r12) \n\t"
        "addc #0, 18(r12) \n\t"
        "addc #0, 20(r12) \n\t"
        "addc #0, 22(r12) \n\t"
        "addc #0, 24(r12) \n\t"
        "addc #0, 26(r12) \n\t"
        "addc #0, 28(r12) \n\t"
        "addc #0, 30(r12) \n\t"
        "mov #0, r14 \n\t"
        "adc r14 \n\t"
        "mov r14, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "add " uECC_MSP430_RESLO ", 0(r12) \n\t"
#if uECC_MSP430_DISABLE_INTERRUPTS
        "pop r2 \n\t"
#endif
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && (uECC_PLATFORM == uECC_pic18)

uECC_NOINLINE static void fe25519_reduce512(uECC_word_t *result, uECC_word_t *product) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)result;
    uECC_pic18_g.left = (uint16_t)product;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        /* FSR0 = lo, FSR1 = hi (product + 32), FSR2 = result. */
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        "movlw 32 \n"
        "addwf fsr1l,f,c \n"
        "movlw 0 \n"
        "addwfc fsr1h,f,c \n"
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "clrf " uECC_PIC18_G(23) ",b \n"
        "movlw 32 \n"
        "movwf " uECC_PIC18_G(7) ",b \n"
        "uecc_pic18_x25519_loop1: \n"
        "movf postinc1,w,c \n"
        "mullw 38 \n"
        "movf postinc0,w,c \n"
        "addwf " uECC_PIC18_G(23) ",w,b \n"
        "movwf " uECC_PIC18_G(24) ",b \n"
        "movlw 0 \n"
        "addwfc prodh,f,c \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_G(24) ",w,b \n"
        "movwf postinc2,c \n"
        "movlw 0 \n"
        "addwfc prodh,w,c \n"
        "movwf " uECC_PIC18_G(23) ",b \n"
        "decfsz " uECC_PIC18_G(7) ",f,b \n"
        "bra uecc_pic18_x25519_loop1 \n"
        /* Fold carry * 38 (<= 1444) into result[0..31]. */
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_G(23) ",w,b \n"
        "mullw 38 \n"
        "movf prodl,w,c \n"
        "addwf postinc2,f,c \n"
        "movf prodh,w,c \n"
        "addwfc postinc2,f,c \n"
        "movlw 30 \n"
        "movwf " uECC_PIC18_G(7) ",b \n"
        "uecc_pic18_x25519_loop2: \n"
        "movlw 0 \n"
        "addwfc postinc2,f,c \n"
        "decfsz " uECC_PIC18_G(7) ",f,b \n"
        "bra uecc_pic18_x25519_loop2 \n"
        /* Add 38 * C into result[0..1] (branchless: C in status). */
        "movlw 0 \n"
        "addwfc wreg,w,c \n"
        "mullw 38 \n"
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf prodl,w,c \n"
        "addwf postinc2,f,c \n"
        "movlw 0 \n"
        "addwfc indf2,f,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}

#elif uECC_X25519_ASM_FE && (uECC_PLATFORM == uECC_pic24)

uECC_NOINLINE static void fe25519_reduce512(uint16_t *result, uint16_t *product) {
    register uint16_t *w0 __asm__("w0") = result;
    register uint16_t *w1 __asm__("w1") = product;
    __asm__ volatile (
        "mov #38, w7 \n\t"
        "mov #0, w3 \n\t"
        "mov #16, w6 \n\t"
        "1: \n\t"
        "mov [w1+32], w2 \n\t"
        "mul.uu w7, w2, w4 \n\t"
        "mov [w1++], w2 \n\t"
        "add w2, w3, w2 \n\t"
        "mov #0, w3 \n\t"
        "addc w3, #0, w3 \n\t"
        "add w2, w4, w2 \n\t"
        "addc w3, w5, w3 \n\t"
        "mov w2, [w0++] \n\t"
        "dec w6, w6 \n\t"
        "bra nz, 1b \n\t"
        /* Fold carry * 38 (<= 1444) into result[0..15] without clobbering C. */
        "sub #32, w0 \n\t"
        "mul.uu w7, w3, w4 \n\t"
        "mov #0, w2 \n\t"
        "add w4, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, [w0], [w0++] \n\t"
        "addc w2, #0, w3 \n\t"
        "mul.uu w7, w3, w4 \n\t"
        "sub #32, w0 \n\t"
        "add w4, [w0], [w0] \n\t"
        : "+r" (w0), "+r" (w1)
        :
        : "w2", "w3", "w4", "w5", "w6", "w7", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && (uECC_PLATFORM == uECC_dspic33a)

uECC_NOINLINE static void fe25519_reduce512(uint32_t *result, uint32_t *product) {
    register uint32_t *w0 __asm__("w0") = result;
    register uint32_t *w1 __asm__("w1") = product;
    __asm__ volatile (
        "movs.l #38, w7 \n\t"
        "clr.l w3 \n\t"
        "clr.l w8 \n\t"
        "movs.l #8, w6 \n\t"
        "1: \n\t"
        "mov.l [w1+32], w2 \n\t"
        "muluu.d w2, w7, w4 \n\t"
        "mov.l [w1++], w2 \n\t"
        "add.l w2, w3, w2 \n\t"
        "clr.l w3 \n\t"
        "addc.l w3, w8, w3 \n\t"
        "add.l w2, w4, w2 \n\t"
        "addc.l w3, w5, w3 \n\t"
        "mov.l w2, [w0++] \n\t"
        "dec.l w6, w6 \n\t"
        "bra nz, 1b \n\t"
        /* Fold carry * 38 (<= 1444) into result[0..7] without clobbering C. */
        "sub.l w0, #32, w0 \n\t"
        "muluu.d w3, w7, w4 \n\t"
        "add.l w4, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, [w0], [w0++] \n\t"
        "addc.l w8, #0, w3 \n\t"
        "muluu.d w3, w7, w4 \n\t"
        "sub.l w0, #32, w0 \n\t"
        "mov.l [w0], w2 \n\t"
        "add.l w2, w4, w2 \n\t"
        "mov.l w2, [w0] \n\t"
        : "+r" (w0), "+r" (w1)
        :
        : "w2", "w3", "w4", "w5", "w6", "w7", "w8", "cc", "memory"
    );
}

#elif uECC_X25519_ASM_FE && (uECC_PLATFORM == uECC_mips)

uECC_NOINLINE static void fe25519_reduce512(uint32_t *result, uint32_t *product) {
    uint32_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t10, t11, t12;
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "li %[t10], 1 \n\t"
        "li %[t11], 38 \n\t"
        "mtlo $0 \n\t"
        "mthi $0 \n\t"
        "lw %[t0], 0(%[prod]) \n\t"
        "lw %[t8], 32(%[prod]) \n\t"
        "maddu %[t0], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t0] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t1], 4(%[prod]) \n\t"
        "lw %[t8], 36(%[prod]) \n\t"
        "maddu %[t1], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t1] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t2], 8(%[prod]) \n\t"
        "lw %[t8], 40(%[prod]) \n\t"
        "maddu %[t2], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t2] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t3], 12(%[prod]) \n\t"
        "lw %[t8], 44(%[prod]) \n\t"
        "maddu %[t3], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t3] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t4], 16(%[prod]) \n\t"
        "lw %[t8], 48(%[prod]) \n\t"
        "maddu %[t4], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t4] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t5], 20(%[prod]) \n\t"
        "lw %[t8], 52(%[prod]) \n\t"
        "maddu %[t5], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t5] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t6], 24(%[prod]) \n\t"
        "lw %[t8], 56(%[prod]) \n\t"
        "maddu %[t6], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t6] \n\t"
        "mfhi %[t12] \n\t"
        "mtlo %[t12] \n\t"
        "mthi $0 \n\t"
        "lw %[t7], 28(%[prod]) \n\t"
        "lw %[t8], 60(%[prod]) \n\t"
        "maddu %[t7], %[t10] \n\t"
        "maddu %[t8], %[t11] \n\t"
        "mflo %[t7] \n\t"
        "mfhi %[t12] \n\t"
        /* Fold t12 * 38 (<= 1444) into t0..t7. */
        "mul %[t12], %[t12], %[t11] \n\t"
        "addu %[t0], %[t0], %[t12] \n\t"
        "sltu %[t8], %[t0], %[t12] \n\t"
        "addu %[t1], %[t1], %[t8] \n\t"
        "sltu %[t8], %[t1], %[t8] \n\t"
        "addu %[t2], %[t2], %[t8] \n\t"
        "sltu %[t8], %[t2], %[t8] \n\t"
        "addu %[t3], %[t3], %[t8] \n\t"
        "sltu %[t8], %[t3], %[t8] \n\t"
        "addu %[t4], %[t4], %[t8] \n\t"
        "sltu %[t8], %[t4], %[t8] \n\t"
        "addu %[t5], %[t5], %[t8] \n\t"
        "sltu %[t8], %[t5], %[t8] \n\t"
        "addu %[t6], %[t6], %[t8] \n\t"
        "sltu %[t8], %[t6], %[t8] \n\t"
        "addu %[t7], %[t7], %[t8] \n\t"
        "sltu %[t8], %[t7], %[t8] \n\t"
        "mul %[t8], %[t8], %[t11] \n\t"
        "addu %[t0], %[t0], %[t8] \n\t"
        "sw %[t0], 0(%[res]) \n\t"
        "sw %[t1], 4(%[res]) \n\t"
        "sw %[t2], 8(%[res]) \n\t"
        "sw %[t3], 12(%[res]) \n\t"
        "sw %[t4], 16(%[res]) \n\t"
        "sw %[t5], 20(%[res]) \n\t"
        "sw %[t6], 24(%[res]) \n\t"
        "sw %[t7], 28(%[res]) \n\t"
        ".set pop \n\t"
        : [t0] "=&r" (t0), [t1] "=&r" (t1), [t2] "=&r" (t2), [t3] "=&r" (t3),
          [t4] "=&r" (t4), [t5] "=&r" (t5), [t6] "=&r" (t6), [t7] "=&r" (t7),
          [t8] "=&r" (t8), [t10] "=&r" (t10), [t11] "=&r" (t11), [t12] "=&r" (t12)
        : [res] "r" (result), [prod] "r" (product)
        : "hi", "lo", "memory"
    );
}

#else /* Portable C fe25519_reduce512 (works for W = 1, 2, 4, 8 with or without int128) */

uECC_NOINLINE static void fe25519_reduce512(uECC_word_t *result, uECC_word_t *product) {
    wordcount_t i;
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
    uint64_t carry = 0;
    for (i = 0; i < 4; ++i) {
        uint64_t hi = product[i + 4];
        uint64_t p_lo = (uint64_t)(uint32_t)hi * 38ull;
        uint64_t p_hi = (hi >> 32) * 38ull;
        uint64_t mul_lo = p_lo + (p_hi << 32);
        uint64_t mul_hi = (p_hi >> 32) + (mul_lo < p_lo);
        uint64_t s1 = product[i] + mul_lo;
        uint64_t c1 = (s1 < product[i]);
        uint64_t s2 = s1 + carry;
        uint64_t c2 = (s2 < s1);
        result[i] = s2;
        carry = mul_hi + c1 + c2;
    }
    carry *= 38ull;
    for (i = 0; i < 4; ++i) {
        uint64_t sum = result[i] + carry;
        carry = (sum < carry);
        result[i] = sum;
    }
    result[0] += carry * 38ull;
#else
    uECC_word_t carry = 0;
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_dword_t hi = (uECC_dword_t)product[i + uECC_X25519_WORDS];
#if (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)
        /* Avoid software __mulsi3 call on MSP430 without hardware multiplier: 38 = 32 + 4 + 2. */
        uECC_dword_t prod = (hi << 5) + (hi << 2) + (hi << 1);
#else
        uECC_dword_t prod = hi * 38u;
#endif
        uECC_dword_t acc = (uECC_dword_t)product[i] + prod + carry;
        result[i] = (uECC_word_t)acc;
        carry = (uECC_word_t)(acc >> uECC_WORD_BITS);
    }
#if (uECC_WORD_SIZE == 1)
    {
        uint16_t fold = (uint16_t)((uint16_t)carry * 38u);
        for (i = 0; i < 32; ++i) {
            uint16_t acc = (uint16_t)result[i] + fold;
            result[i] = (uint8_t)acc;
            fold = acc >> 8;
        }
        {
            uint16_t acc = (uint16_t)result[0] + (uint16_t)((uint8_t)fold * 38u);
            result[0] = (uint8_t)acc;
            result[1] = (uint8_t)(result[1] + (uint8_t)(acc >> 8));
        }
    }
#else
    {
        uECC_word_t fold = FE25519_MUL38_SMALL(carry);
        for (i = 0; i < uECC_X25519_WORDS; ++i) {
            uECC_word_t sum = (uECC_word_t)(result[i] + fold);
            fold = (uECC_word_t)uECC_WORD_LT(sum, fold);
            result[i] = sum;
        }
        result[0] = (uECC_word_t)(result[0] + (uECC_word_t)(FE25519_BIT_MASK(fold) & 38u));
    }
#endif
#endif
}

#endif /* fe25519_reduce512 */
#endif /* !uECC_X25519_ARM_FUSED */

#if uECC_X25519_ARM_FUSED

#if (__ARM_ARCH >= 5) || (uECC_PLATFORM == uECC_arm_thumb2)
#define uECC_X25519_ARM_RET_POP "pop   {r4-r11, pc} \n\t"
#else
#define uECC_X25519_ARM_RET_POP "pop   {r4-r11, lr} \n\t" "bx    lr \n\t"
#endif

__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_fe25519_reduce_tail(void) __asm__("uECC_fe25519_reduce_tail");
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_fe25519_reduce_tail(void) {
    __asm__ volatile (
        ".syntax unified \n\t"
#if uECC_ARM_USE_UMAAL
        "ldm r1!, {r2-r9} \n\t"
        "mov r10, #38 \n\t"
        "mov r11, #0 \n\t"
        "ldr r12, [r1, #0] \n\t"
        "umaal r2, r11, r12, r10 \n\t"
        "ldr r12, [r1, #4] \n\t"
        "umaal r3, r11, r12, r10 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "umaal r4, r11, r12, r10 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "umaal r5, r11, r12, r10 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "umaal r6, r11, r12, r10 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "umaal r7, r11, r12, r10 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "umaal r8, r11, r12, r10 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "umaal r9, r11, r12, r10 \n\t"
        "mul r11, r11, r10 \n\t"
        "adds r2, r2, r11 \n\t"
        "adcs r3, r3, #0 \n\t"
        "adcs r4, r4, #0 \n\t"
        "adcs r5, r5, #0 \n\t"
        "adcs r6, r6, #0 \n\t"
        "adcs r7, r7, #0 \n\t"
        "adcs r8, r8, #0 \n\t"
        "adcs r9, r9, #0 \n\t"
        "sbc r12, r12, r12 \n\t"
        "bic r12, r10, r12 \n\t"
        "add r2, r2, r12 \n\t"
        "stm r0, {r2-r9} \n\t"
#else
        "ldm r1!, {r2-r9} \n\t"
        "mov r10, #38 \n\t"
        "ldr r11, [r1, #0] \n\t"
        "umull r12, lr, r11, r10 \n\t"
        "adds r2, r2, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #4] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r3, r3, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r4, r4, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r5, r5, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r6, r6, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r7, r7, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r8, r8, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "umull r12, lr, r12, r10 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r9, r9, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "mul r11, r11, r10 \n\t"
        "adds r2, r2, r11 \n\t"
        "adcs r3, r3, #0 \n\t"
        "adcs r4, r4, #0 \n\t"
        "adcs r5, r5, #0 \n\t"
        "adcs r6, r6, #0 \n\t"
        "adcs r7, r7, #0 \n\t"
        "adcs r8, r8, #0 \n\t"
        "adcs r9, r9, #0 \n\t"
        "sbc r12, r12, r12 \n\t"
        "bic r12, r10, r12 \n\t"
        "add r2, r2, r12 \n\t"
        "stm r0, {r2-r9} \n\t"
#endif
        "add sp, sp, #68 \n\t"
        uECC_X25519_ARM_RET_POP
        RESUME_SYNTAX
    );
}

__attribute__((naked, noinline))
static void fe25519_mul(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    (void)r; (void)a; (void)b;
    __asm__ volatile (
        ".syntax unified \n\t"
        "push  {r0, r4-r11, lr} \n\t"
        "sub   sp, sp, #64 \n\t"
        "mov   r0, sp \n\t"
        FAST_MULT_ASM_8
        "ldr   r0, [sp, #64] \n\t"
        "mov   r1, sp \n\t"
        "b     uECC_fe25519_reduce_tail \n\t"
        RESUME_SYNTAX
    );
}

#if uECC_SQUARE_FUNC
__attribute__((naked, noinline))
static void fe25519_sq(uint32_t *r, const uint32_t *a) {
    (void)r; (void)a;
    __asm__ volatile (
        ".syntax unified \n\t"
        "push  {r0, r4-r11, lr} \n\t"
        "sub   sp, sp, #64 \n\t"
        "mov   r0, sp \n\t"
        FAST_SQUARE_ASM_8
        "ldr   r0, [sp, #64] \n\t"
        "mov   r1, sp \n\t"
        "b     uECC_fe25519_reduce_tail \n\t"
        RESUME_SYNTAX
    );
}
#else
uECC_NOINLINE static void fe25519_sq(uint32_t *r, const uint32_t *a) {
    fe25519_mul(r, a, a);
}
#endif

#else /* !uECC_X25519_ARM_FUSED */

uECC_NOINLINE static void fe25519_mul(uECC_word_t *r, const uECC_word_t *a, const uECC_word_t *b) {
    uECC_word_t product[2 * uECC_X25519_WORDS];
    uECC_vli_mult(product, a, b, uECC_X25519_WORDS);
    fe25519_reduce512(r, product);
}

uECC_NOINLINE static void fe25519_sq(uECC_word_t *r, const uECC_word_t *a) {
    uECC_word_t product[2 * uECC_X25519_WORDS];
#if uECC_SQUARE_FUNC
    uECC_vli_square(product, a, uECC_X25519_WORDS);
#else
    uECC_vli_mult(product, a, a, uECC_X25519_WORDS);
#endif
    fe25519_reduce512(r, product);
}

#endif /* uECC_X25519_ARM_FUSED */

/* ---- fe25519_mul121665(r, a) and fe25519_mul9(r, a) ---- */

#if uECC_X25519_ASM_FE && uECC_IS_ARM32_OR_THUMB2

uECC_NOINLINE static void fe25519_mul_small_arm(uint32_t *r, const uint32_t *a, uint32_t k) {
    register uint32_t *r0 __asm__("r0") = r;
    register const uint32_t *r1 __asm__("r1") = a;
    register uint32_t r2 __asm__("r2") = k;
    __asm__ volatile (
        ".syntax unified \n\t"
#if uECC_ARM_USE_UMAAL
        "mov r11, #0 \n\t"
        "ldr r12, [r1, #0] \n\t"
        "mov r3, #0 \n\t"
        "umaal r3, r11, r12, r2 \n\t"
        "ldr r12, [r1, #4] \n\t"
        "mov r4, #0 \n\t"
        "umaal r4, r11, r12, r2 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "mov r5, #0 \n\t"
        "umaal r5, r11, r12, r2 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "mov r6, #0 \n\t"
        "umaal r6, r11, r12, r2 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "mov r7, #0 \n\t"
        "umaal r7, r11, r12, r2 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "mov r8, #0 \n\t"
        "umaal r8, r11, r12, r2 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "mov r9, #0 \n\t"
        "umaal r9, r11, r12, r2 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "mov r10, #0 \n\t"
        "umaal r10, r11, r12, r2 \n\t"
#else
        "ldr r12, [r1, #0] \n\t"
        "umull r3, r11, r12, r2 \n\t"
        "ldr r12, [r1, #4] \n\t"
        "mov r4, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r4, r11, r12, r2 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "mov r5, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r5, r11, r12, r2 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "mov r6, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r6, r11, r12, r2 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "mov r7, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r7, r11, r12, r2 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "mov r8, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r8, r11, r12, r2 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "mov r9, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r9, r11, r12, r2 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "mov r10, r11 \n\t"
        "mov r11, #0 \n\t"
        "umlal r10, r11, r12, r2 \n\t"
#endif
        "mov r12, #38 \n\t"
        "mul r11, r11, r12 \n\t"
        "adds r3, r3, r11 \n\t"
        "adcs r4, r4, #0 \n\t"
        "adcs r5, r5, #0 \n\t"
        "adcs r6, r6, #0 \n\t"
        "adcs r7, r7, #0 \n\t"
        "adcs r8, r8, #0 \n\t"
        "adcs r9, r9, #0 \n\t"
        "adcs r10, r10, #0 \n\t"
        "mov r11, #0 \n\t"
        "adc r11, r11, #0 \n\t"
        "mla r3, r11, r12, r3 \n\t"
        "stm r0, {r3-r10} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
}

#define fe25519_mul121665(r, a) fe25519_mul_small_arm((r), (a), 121665u)
#define fe25519_mul9(r, a)      fe25519_mul_small_arm((r), (a), 9u)

#else /* Portable C fe25519_mul121665 / fe25519_mul9 */

uECC_NOINLINE static void fe25519_mul121665(uECC_word_t *r, const uECC_word_t *a) {
    wordcount_t i;
#if (uECC_WORD_SIZE == 1)
    /* 121665 = 0x01DB41 = 0x41 + 0xDB*256 + 0x01*65536.
       Use strictly constant-time 8x8 -> 16 hardware multiplies (no 32-bit ___lmul on PIC18). */
    uint8_t c0 = 0, c1 = 0, c2 = 0;
    for (i = 0; i < 32; ++i) {
        uint8_t v = a[i];
        uint16_t s0 = (uint16_t)((uint16_t)v * 0x41u + c0);
        uint16_t s1 = (uint16_t)((uint16_t)v * 0xDBu + c1 + (s0 >> 8));
        uint16_t s2 = (uint16_t)((uint16_t)v + c2 + (s1 >> 8));
        r[i] = (uint8_t)s0;
        c0 = (uint8_t)s1;
        c1 = (uint8_t)s2;
        c2 = (uint8_t)(s2 >> 8);
    }
    /* Fold carry = (c0, c1, c2) * 38 (< 4,623,270) into r[0..31]. */
    {
        uint16_t f0 = (uint16_t)((uint16_t)c0 * 38u);
        uint16_t f1 = (uint16_t)((uint16_t)c1 * 38u + (f0 >> 8));
        uint8_t b0 = (uint8_t)f0;
        uint8_t b1 = (uint8_t)f1;
        uint8_t b2 = (uint8_t)((uint16_t)c2 * 38u + (f1 >> 8));
        uint16_t acc = (uint16_t)r[0] + b0;
        r[0] = (uint8_t)acc;
        acc = (uint16_t)r[1] + b1 + (acc >> 8);
        r[1] = (uint8_t)acc;
        acc = (uint16_t)r[2] + b2 + (acc >> 8);
        r[2] = (uint8_t)acc;
        c0 = (uint8_t)(acc >> 8);
        for (i = 3; i < 32; ++i) {
            acc = (uint16_t)r[i] + c0;
            r[i] = (uint8_t)acc;
            c0 = (uint8_t)(acc >> 8);
        }
        acc = (uint16_t)r[0] + (uint8_t)(FE25519_BIT_MASK(c0) & 38u);
        r[0] = (uint8_t)acc;
        acc = (uint16_t)r[1] + (acc >> 8);
        r[1] = (uint8_t)acc;
        r[2] = (uint8_t)(r[2] + (uint8_t)(acc >> 8));
    }
#elif (uECC_WORD_SIZE == 2)
    uint32_t carry = 0;
    for (i = 0; i < 16; ++i) {
        /* 121665 = 2^16 + 0xDB41: keep intermediate <= 0xDB4024BE (< 2^32). */
        uint32_t p = (uint32_t)uECC_MUL_WORD(a[i], (uint16_t)0xDB41u) + (uint16_t)carry;
        r[i] = (uint16_t)p;
        carry = (p >> 16) + (uint32_t)a[i] + (carry >> 16);
    }
    {
        /* carry < 121665; fold = carry * 38 < 4,623,270. */
        uint32_t fold = (carry << 5) + (carry << 2) + (carry << 1);
        for (i = 0; i < 16; ++i) {
            uint32_t acc = (uint32_t)r[i] + fold;
            r[i] = (uint16_t)acc;
            fold = acc >> 16;
        }
        {
            uint32_t acc = (uint32_t)r[0] + (uint16_t)(FE25519_BIT_MASK((uint16_t)fold) & 38u);
            r[0] = (uint16_t)acc;
            r[1] = (uint16_t)(r[1] + (uint16_t)(acc >> 16));
        }
    }
#elif (uECC_WORD_SIZE == 4)
    uint32_t carry = 0;
    for (i = 0; i < 8; ++i) {
        uint64_t acc = (uint64_t)a[i] * 121665ull + carry;
        r[i] = (uint32_t)acc;
        carry = (uint32_t)(acc >> 32);
    }
    carry *= 38u;
    for (i = 0; i < 8; ++i) {
        uint32_t sum = r[i] + carry;
        carry = (uint32_t)uECC_WORD_LT(sum, carry);
        r[i] = sum;
    }
    r[0] += FE25519_BIT_MASK(carry) & 38u;
#else /* uECC_WORD_SIZE == 8 && !SUPPORTS_INT128 */
    uint64_t carry = 0;
    for (i = 0; i < 4; ++i) {
        uint64_t v = a[i];
        uint64_t p_lo = (uint64_t)(uint32_t)v * 121665ull;
        uint64_t p_hi = (v >> 32) * 121665ull;
        uint64_t mul_lo = p_lo + (p_hi << 32);
        uint64_t mul_hi = (p_hi >> 32) + (mul_lo < p_lo);
        uint64_t sum = mul_lo + carry;
        r[i] = sum;
        carry = mul_hi + (sum < mul_lo);
    }
    carry *= 38ull;
    for (i = 0; i < 4; ++i) {
        uint64_t sum = r[i] + carry;
        carry = (sum < carry);
        r[i] = sum;
    }
    r[0] += carry * 38ull;
#endif
}

uECC_NOINLINE static void fe25519_mul9(uECC_word_t *r, const uECC_word_t *a) {
    uECC_word_t carry = 0;
    wordcount_t i;
#if (uECC_WORD_SIZE == 1)
    for (i = 0; i < 32; ++i) {
        uint16_t acc = (uint16_t)(((uint16_t)a[i] << 3) + a[i] + carry);
        r[i] = (uint8_t)acc;
        carry = (uint8_t)(acc >> 8);
    }
    {
        uint16_t fold = (uint16_t)(((uint16_t)carry << 5) + ((uint16_t)carry << 2) + ((uint16_t)carry << 1));
        for (i = 0; i < 32; ++i) {
            uint16_t acc = (uint16_t)r[i] + fold;
            r[i] = (uint8_t)acc;
            fold = acc >> 8;
        }
        {
            uint16_t acc = (uint16_t)r[0] + (uint8_t)(FE25519_BIT_MASK((uint8_t)fold) & 38u);
            r[0] = (uint8_t)acc;
            r[1] = (uint8_t)(r[1] + (uint8_t)(acc >> 8));
        }
    }
#elif (uECC_WORD_SIZE == 2) || (uECC_WORD_SIZE == 4)
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_dword_t acc = ((uECC_dword_t)a[i] << 3) + (uECC_dword_t)a[i] + carry;
        r[i] = (uECC_word_t)acc;
        carry = (uECC_word_t)(acc >> uECC_WORD_BITS);
    }
    {
        uECC_word_t fold = FE25519_MUL38_SMALL(carry);
        for (i = 0; i < uECC_X25519_WORDS; ++i) {
            uECC_word_t sum = (uECC_word_t)(r[i] + fold);
            fold = (uECC_word_t)uECC_WORD_LT(sum, fold);
            r[i] = sum;
        }
        r[0] = (uECC_word_t)(r[0] + (uECC_word_t)(FE25519_BIT_MASK(fold) & 38u));
    }
#else /* uECC_WORD_SIZE == 8 && !SUPPORTS_INT128 */
    for (i = 0; i < 4; ++i) {
        uint64_t v = a[i];
        uint64_t lo = v << 3;
        uint64_t hi = v >> 61;
        uint64_t s1 = v + lo;
        uint64_t c1 = (s1 < v);
        uint64_t s2 = s1 + carry;
        uint64_t c2 = (s2 < s1);
        r[i] = s2;
        carry = hi + c1 + c2;
    }
    {
        uint64_t fold = carry * 38ull;
        for (i = 0; i < 4; ++i) {
            uint64_t sum = r[i] + fold;
            fold = (sum < fold);
            r[i] = sum;
        }
        r[0] += fold * 38ull;
    }
#endif
}

#endif /* fe25519_mul121665 / fe25519_mul9 */

#endif /* 64-bit int128 vs embedded/portable */

/* ---- Field inversion modulo p = 2^255 - 19 (with inv(0) == 0 per RFC 7748) ---- */

#if uECC_X25519_USE_SAFEGCD

uECC_NOINLINE static void fe25519_inv(uECC_word_t *out, const uECC_word_t *z) {
    uECC_word_t p[uECC_X25519_WORDS];
    uECC_word_t zc[uECC_X25519_WORDS];
    wordcount_t i;

    /* Build p = 2^255 - 19 in RAM (0 bytes .rodata; safe on AVR/PIC18). */
    p[0] = (uECC_word_t)(~((uECC_word_t)18u));
    for (i = 1; i < uECC_X25519_WORDS - 1; ++i) {
        p[i] = (uECC_word_t)(~((uECC_word_t)0u));
    }
    p[uECC_X25519_WORDS - 1] = (uECC_word_t)(HIGH_BIT_SET - 1u);

    uECC_vli_set(zc, z, uECC_X25519_WORDS);
    fe25519_canonical(zc);
    uECC_vli_modInv(out, zc, p, uECC_X25519_WORDS);
}

#else /* Constant-time Fermat addition chain: z^(2^255 - 21) (254S + 11M) */

uECC_NOINLINE static void fe25519_sq_n(uECC_word_t *out, const uECC_word_t *in, unsigned count) {
    fe25519_sq(out, in);
    while (--count) {
        fe25519_sq(out, out);
    }
}

uECC_NOINLINE static void fe25519_inv(uECC_word_t *out, const uECC_word_t *z) {
    uECC_word_t t0[uECC_X25519_WORDS];
    uECC_word_t t1[uECC_X25519_WORDS];
    uECC_word_t t2[uECC_X25519_WORDS];
    uECC_word_t t3[uECC_X25519_WORDS];

    fe25519_sq(t0, z);               /* z^2 */
    fe25519_sq_n(t1, t0, 2);         /* z^8 */
    fe25519_mul(t1, t1, z);          /* z^9 */
    fe25519_mul(t0, t0, t1);         /* z^11 (kept in t0 until final step) */
    fe25519_sq(t2, t0);              /* z^22 */
    fe25519_mul(t1, t1, t2);         /* z^(2^5 - 1) */
    fe25519_sq_n(t2, t1, 5);
    fe25519_mul(t1, t2, t1);         /* z^(2^10 - 1) */
    fe25519_sq_n(t2, t1, 10);
    fe25519_mul(t2, t2, t1);         /* z^(2^20 - 1) */
    fe25519_sq_n(t3, t2, 20);
    fe25519_mul(t2, t3, t2);         /* z^(2^40 - 1) */
    fe25519_sq_n(t2, t2, 10);
    fe25519_mul(t1, t2, t1);         /* z^(2^50 - 1) (kept in t1) */
    fe25519_sq_n(t2, t1, 50);
    fe25519_mul(t2, t2, t1);         /* z^(2^100 - 1) */
    fe25519_sq_n(t3, t2, 100);
    fe25519_mul(t2, t3, t2);         /* z^(2^200 - 1) */
    fe25519_sq_n(t2, t2, 50);
    fe25519_mul(t2, t2, t1);         /* z^(2^250 - 1) */
    fe25519_sq_n(t2, t2, 5);
    fe25519_mul(out, t2, t0);        /* z^(2^255 - 21) */
}

#endif /* uECC_X25519_USE_SAFEGCD */

/* ---- RFC 7748 Constant-Time Montgomery Ladder ---- */

uECC_NOINLINE static void x25519_scalarmult(uint8_t out[32],
                              const uint8_t scalar[32],
                              const uint8_t u_bytes[32],
                              int base_is_9) {
    uint8_t k[32];
    uECC_word_t x1[uECC_X25519_WORDS];
    uECC_word_t x2[uECC_X25519_WORDS], z2[uECC_X25519_WORDS];
    uECC_word_t x3[uECC_X25519_WORDS], z3[uECC_X25519_WORDS];
    uECC_word_t tmp0[uECC_X25519_WORDS], tmp1[uECC_X25519_WORDS];
    uECC_word_t swap = 0;
    int t;
    unsigned i;

    for (i = 0; i < 32; ++i) {
        k[i] = scalar[i];
    }
    k[0] &= 248u;
    k[31] &= 127u;
    k[31] |= 64u;

    if (base_is_9) {
        uECC_vli_clear(x3, uECC_X25519_WORDS);
        x3[0] = 9u;
    } else {
        fe25519_from_bytes(x1, u_bytes);
        uECC_vli_set(x3, x1, uECC_X25519_WORDS);
    }

    uECC_vli_clear(x2, uECC_X25519_WORDS);
    x2[0] = 1u;
    uECC_vli_clear(z2, uECC_X25519_WORDS);
    uECC_vli_clear(z3, uECC_X25519_WORDS);
    z3[0] = 1u;

    for (t = 254; t >= 0; --t) {
        uECC_word_t kt = (uECC_word_t)((k[t >> 3] >> (t & 7)) & 1u);
        swap ^= kt;
        fe25519_cswap(x2, x3, swap);
        fe25519_cswap(z2, z3, swap);
        swap = kt;

        fe25519_add(tmp0, x2, z2);      /* A = x2 + z2 */
        fe25519_sub(tmp1, x2, z2);      /* B = x2 - z2 */
        fe25519_add(x2, x3, z3);        /* C = x3 + z3 */
        fe25519_sub(z2, x3, z3);        /* D = x3 - z3 */
        fe25519_mul(z3, z2, tmp0);      /* DA = D * A */
        fe25519_mul(x3, x2, tmp1);      /* CB = C * B */
        fe25519_sq(x2, tmp0);           /* AA = A^2 */
        fe25519_sq(z2, tmp1);           /* BB = B^2 */
        fe25519_add(tmp0, z3, x3);      /* DA + CB */
        fe25519_sub(tmp1, z3, x3);      /* DA - CB */
        fe25519_sq(x3, tmp0);           /* x3' = (DA + CB)^2 */
        fe25519_sq(tmp0, tmp1);         /* (DA - CB)^2 */
        if (base_is_9) {
            fe25519_mul9(z3, tmp0);     /* z3' = 9 * (DA - CB)^2 */
        } else {
            fe25519_mul(z3, tmp0, x1);  /* z3' = x1 * (DA - CB)^2 */
        }
        fe25519_sub(tmp0, x2, z2);      /* E = AA - BB */
        fe25519_mul121665(tmp1, tmp0);  /* 121665 * E */
        fe25519_add(tmp1, tmp1, x2);    /* AA + 121665 * E */
        fe25519_mul(x2, x2, z2);        /* x2' = AA * BB */
        fe25519_mul(z2, tmp0, tmp1);    /* z2' = E * (AA + 121665 * E) */
    }

    fe25519_cswap(x2, x3, swap);
    fe25519_cswap(z2, z3, swap);

    fe25519_inv(tmp0, z2);
    fe25519_mul(x2, x2, tmp0);
    fe25519_canonical(x2);
    fe25519_to_bytes(out, x2);
}

/* ---- Public X25519 API ---- */

void uECC_x25519_public_key(const uint8_t *private_key, uint8_t *public_key) {
    x25519_scalarmult(public_key, private_key, 0, 1);
}

int uECC_x25519_make_key(uint8_t *public_key, uint8_t *private_key) {
    if (!g_rng_function || !g_rng_function(private_key, 32)) {
        return 0;
    }
    x25519_scalarmult(public_key, private_key, 0, 1);
    return 1;
}

int uECC_x25519_shared_secret(const uint8_t *public_key,
                              const uint8_t *private_key,
                              uint8_t *secret) {
    uint8_t diff = 0;
    unsigned i;
    x25519_scalarmult(secret, private_key, public_key, 0);
    /* Constant-time all-zero check (RFC 7748 Section 6.1). */
    for (i = 0; i < 32; ++i) {
        diff |= secret[i];
    }
    return (diff != 0);
}

#endif /* _UECC_X25519_H_ */
