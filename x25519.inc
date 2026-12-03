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

/* ---- Little-endian RFC 7748 wire encoding ---- */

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

/* Fill z with a random nonzero element in [1, 2^254 - 1] < p if g_rng_function is set
   (returns 1), otherwise set z = 1 and return 0.
   Bit-masking guarantees 1 <= z < 2^254 < p without rejection sampling (constant time). */
uECC_NOINLINE static int fe25519_random_z(uECC_word_t *z) {
    if (!g_rng_function || !g_rng_function((uint8_t *)z, 32u)) {
        uECC_vli_clear(z, uECC_X25519_WORDS);
        z[0] = 1u;
        return 0;
    }
    z[0] |= (uECC_word_t)1u;
    z[uECC_X25519_WORDS - 1] &=
        (uECC_word_t)(((uECC_word_t)HIGH_BIT_SET >> 1) - (uECC_word_t)1u);
    return 1;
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

/* Constant-time helpers: bit (0 or 1) * K without invoking software multiply or branches. */
uECC_INLINE uECC_word_t fe25519_bit_mask(uECC_word_t b) {
    uECC_BARRIER_R(b);
    return (uECC_word_t)((uECC_word_t)0 - b);
}
#define FE25519_BIT_MASK(b) fe25519_bit_mask((uECC_word_t)(b))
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

#if uECC_X25519_COMB
#include "x25519_comb_tables.inc"
#endif

/* ---- Optional per-architecture X25519 assembly overrides ---- */
#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#elif defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 2))
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif
#if uECC_IS_ARM32_OR_THUMB2 || uECC_IS_ARM_THUMB
    #include "asm_x25519_arm.inc"
#elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430)
    #include "asm_x25519_8_16.inc"
#elif (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24) || \
      (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips)
    #include "asm_x25519_pic_mips.inc"
#elif uECC_IS_RISCV32_ASM || uECC_IS_RISCV64_ASM
    #include "asm_x25519_riscv.inc"
#elif uECC_X25519_X64_ASM
    #include "asm_x25519_x64.inc"
#endif
#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#ifndef asm_fe25519_cswap
    #define asm_fe25519_cswap 0
#endif
#ifndef asm_fe25519_add
    #define asm_fe25519_add 0
#endif
#ifndef asm_fe25519_sub
    #define asm_fe25519_sub 0
#endif
#ifndef asm_fe25519_addsub
    #define asm_fe25519_addsub 0
#endif
#ifndef asm_fe25519_reduce512
    #define asm_fe25519_reduce512 0
#endif
#ifndef asm_fe25519_mul
    #define asm_fe25519_mul 0
#endif
#ifndef asm_fe25519_sq
    #define asm_fe25519_sq 0
#endif
#ifndef asm_fe25519_mul121665
    #define asm_fe25519_mul121665 0
#endif
#ifndef asm_fe25519_mul9
    #define asm_fe25519_mul9 0
#endif
#ifndef asm_fe25519_comb_select
    #define asm_fe25519_comb_select 0
#endif

/* ---- Constant-time conditional swap ---- */

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || (uECC_X25519_COMB && !asm_fe25519_comb_select) || (uECC_SUPPORTS_ed25519 && !uECC_X25519_COMB)
#if !asm_fe25519_cswap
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
#endif /* !asm_fe25519_cswap */
#endif /* (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || (uECC_X25519_COMB && !asm_fe25519_comb_select) || (uECC_SUPPORTS_ed25519 && !uECC_X25519_COMB) */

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

#if !asm_fe25519_mul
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
#endif /* !asm_fe25519_mul */

#if !asm_fe25519_sq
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
#endif /* !asm_fe25519_sq */

#if uECC_SUPPORTS_x25519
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
#endif /* uECC_SUPPORTS_x25519 */

#elif (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 && (uECC_OPTIMIZATION_LEVEL >= 1)

/* ---- Fast unrolled 4x64 uECC_dword_t kernels for 64-bit targets (ARM64 / RV64 / x86-64 C fallback) ---- */

#if !asm_fe25519_add
uECC_NOINLINE static void fe25519_add(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uECC_dword_t t;
    uint64_t r0, r1, r2, r3, c;
    t = (uECC_dword_t)a[0] + b[0]; r0 = (uint64_t)t;
    t = (t >> 64) + a[1] + b[1];   r1 = (uint64_t)t;
    t = (t >> 64) + a[2] + b[2];   r2 = (uint64_t)t;
    t = (t >> 64) + a[3] + b[3];   r3 = (uint64_t)t;
    c = FE25519_BIT_MASK((uint64_t)(t >> 64)) & 38ull;
    t = (uECC_dword_t)r0 + c; r0 = (uint64_t)t;
    t = (t >> 64) + r1;       r1 = (uint64_t)t;
    t = (t >> 64) + r2;       r2 = (uint64_t)t;
    t = (t >> 64) + r3;       r3 = (uint64_t)t;
    r[0] = r0 + (FE25519_BIT_MASK((uint64_t)(t >> 64)) & 38ull);
    r[1] = r1;
    r[2] = r2;
    r[3] = r3;
}

#endif /* !asm_fe25519_add */

#if !asm_fe25519_sub
uECC_NOINLINE static void fe25519_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uECC_dword_t t;
    uint64_t r0, r1, r2, r3, bw;
    t = (uECC_dword_t)a[0] - b[0]; r0 = (uint64_t)t;
    t = (uECC_dword_t)a[1] - b[1] - ((uint64_t)(t >> 64) & 1u); r1 = (uint64_t)t;
    t = (uECC_dword_t)a[2] - b[2] - ((uint64_t)(t >> 64) & 1u); r2 = (uint64_t)t;
    t = (uECC_dword_t)a[3] - b[3] - ((uint64_t)(t >> 64) & 1u); r3 = (uint64_t)t;
    bw = FE25519_BIT_MASK((uint64_t)(t >> 64) & 1u) & 38ull;
    t = (uECC_dword_t)r0 - bw; r0 = (uint64_t)t;
    t = (uECC_dword_t)r1 - ((uint64_t)(t >> 64) & 1u); r1 = (uint64_t)t;
    t = (uECC_dword_t)r2 - ((uint64_t)(t >> 64) & 1u); r2 = (uint64_t)t;
    t = (uECC_dword_t)r3 - ((uint64_t)(t >> 64) & 1u); r3 = (uint64_t)t;
    r[0] = r0 - (FE25519_BIT_MASK((uint64_t)(t >> 64) & 1u) & 38ull);
    r[1] = r1;
    r[2] = r2;
    r[3] = r3;
}

#endif /* !asm_fe25519_sub */

#if !asm_fe25519_mul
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

#endif /* !asm_fe25519_mul */

#if !asm_fe25519_sq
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
#endif /* !asm_fe25519_sq */

#if uECC_SUPPORTS_x25519 && !asm_fe25519_mul121665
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
#endif /* uECC_SUPPORTS_x25519 && !asm_fe25519_mul121665 */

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

#if !asm_fe25519_add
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
#endif /* !asm_fe25519_add */

#if !asm_fe25519_sub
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
#endif /* !asm_fe25519_sub */

#endif /* fe25519_add / fe25519_sub */

/* ---- fe25519_reduce512(result, product): result = (lo + 38 * hi) mod (2^256 - 38) ---- */

#if !uECC_X25519_ARM_FUSED && !asm_fe25519_reduce512 && !(asm_fe25519_mul && (asm_fe25519_sq || !uECC_SQUARE_FUNC))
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
        "mul r11, r10, r11 \n\t"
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
        "mul r11, r10, r11 \n\t"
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

#elif uECC_X25519_ASM_FE && (uECC_OPTIMIZATION_LEVEL >= 1) && (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)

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

#elif uECC_X25519_ASM_FE && (uECC_OPTIMIZATION_LEVEL >= 1) && (uECC_PLATFORM == uECC_pic18)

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
        "movwf " uECC_PIC18_C0 ",b \n"
        "movlw 0 \n"
        "addwfc prodh,f,c \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_C0 ",w,b \n"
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
        uint64_t lo32 = (uint64_t)(uint32_t)hi;
        uint64_t hi32 = hi >> 32;
        uint64_t p_lo = (lo32 << 5) + (lo32 << 2) + (lo32 << 1);
        uint64_t p_hi = (hi32 << 5) + (hi32 << 2) + (hi32 << 1);
        uint64_t mul_lo = p_lo + (p_hi << 32);
        uint64_t mul_hi = (p_hi >> 32) + (uint64_t)uECC_WORD_LT(mul_lo, p_lo);
        uint64_t s1 = product[i] + mul_lo;
        uint64_t c1 = (uint64_t)uECC_WORD_LT(s1, product[i]);
        uint64_t s2 = s1 + carry;
        uint64_t c2 = (uint64_t)uECC_WORD_LT(s2, s1);
        result[i] = s2;
        carry = mul_hi + c1 + c2;
    }
    carry = FE25519_MUL38_SMALL(carry);
    for (i = 0; i < 4; ++i) {
        uint64_t sum = result[i] + carry;
        carry = (uint64_t)uECC_WORD_LT(sum, carry);
        result[i] = sum;
    }
    result[0] += FE25519_BIT_MASK(carry) & 38ull;
#else
    uECC_word_t carry = 0;
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
#if ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)) || (uECC_PLATFORM == uECC_arm_thumb)
        /* 38 = 32 + 4 + 2: faster and smaller than a full software multiply on MSP430 SW
           and avoids 64-bit __aeabi_lmul on ARM Thumb-1. */
        uECC_dword_t hi = (uECC_dword_t)product[i + uECC_X25519_WORDS];
        uECC_dword_t prod = (uECC_dword_t)((hi << 5) + (hi << 2) + (hi << 1));
#else
        uECC_dword_t prod = uECC_MUL_WORD(product[i + uECC_X25519_WORDS], (uECC_word_t)38u);
#endif
        uECC_dword_t acc = (uECC_dword_t)((uECC_dword_t)product[i] + prod + carry);
        result[i] = (uECC_word_t)acc;
        carry = (uECC_word_t)(acc >> uECC_WORD_BITS);
    }
#if (uECC_WORD_SIZE == 1)
    {
        uint16_t fold = (uint16_t)uECC_MUL_WORD(carry, (uint8_t)38u);
        for (i = 0; i < 32; ++i) {
            uint16_t acc = (uint16_t)result[i] + fold;
            result[i] = (uint8_t)acc;
            fold = acc >> 8;
        }
        {
            uint16_t acc = (uint16_t)result[0] + (uint8_t)(FE25519_BIT_MASK((uint8_t)fold) & 38u);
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
#endif /* !uECC_X25519_ARM_FUSED && !asm_fe25519_reduce512 && !(asm_fe25519_mul && (asm_fe25519_sq || !uECC_SQUARE_FUNC)) */

#if uECC_X25519_ARM_FUSED && !asm_fe25519_mul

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
        "mul r11, r10, r11 \n\t"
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
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r3, r3, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #8] \n\t"
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r4, r4, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #12] \n\t"
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r5, r5, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #16] \n\t"
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r6, r6, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #20] \n\t"
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r7, r7, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #24] \n\t"
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r8, r8, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "ldr r12, [r1, #28] \n\t"
        "umull r12, lr, r10, r12 \n\t"
        "adds r12, r12, r11 \n\t"
        "adc lr, lr, #0 \n\t"
        "adds r9, r9, r12 \n\t"
        "adc r11, lr, #0 \n\t"
        "mul r11, r10, r11 \n\t"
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
static void fe25519_mul(uint32_t *r uECC_MAYBE_UNUSED, const uint32_t *a uECC_MAYBE_UNUSED, const uint32_t *b uECC_MAYBE_UNUSED) {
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
static void fe25519_sq(uint32_t *r uECC_MAYBE_UNUSED, const uint32_t *a uECC_MAYBE_UNUSED) {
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

#else /* !uECC_X25519_ARM_FUSED || asm_fe25519_mul */

#if !asm_fe25519_mul
uECC_NOINLINE static void fe25519_mul(uECC_word_t *r, const uECC_word_t *a, const uECC_word_t *b) {
    uECC_word_t product[2 * uECC_X25519_WORDS];
    uECC_vli_mult(product, a, b, uECC_X25519_WORDS);
    fe25519_reduce512(r, product);
}
#endif /* !asm_fe25519_mul */

#if !asm_fe25519_sq
uECC_NOINLINE static void fe25519_sq(uECC_word_t *r, const uECC_word_t *a) {
#if asm_fe25519_mul && !uECC_SQUARE_FUNC
    fe25519_mul(r, a, a);
#else
    uECC_word_t product[2 * uECC_X25519_WORDS];
#if uECC_SQUARE_FUNC
    uECC_vli_square(product, a, uECC_X25519_WORDS);
#else
    uECC_vli_mult(product, a, a, uECC_X25519_WORDS);
#endif
    fe25519_reduce512(r, product);
#endif
}
#endif /* !asm_fe25519_sq */

#endif /* uECC_X25519_ARM_FUSED && !asm_fe25519_mul */

/* ---- fe25519_mul121665(r, a) and fe25519_mul9(r, a) ---- */
#if uECC_SUPPORTS_x25519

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
        "mul r11, r12, r11 \n\t"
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

#if !asm_fe25519_mul121665
uECC_NOINLINE static void fe25519_mul121665(uECC_word_t *r, const uECC_word_t *a) {
    wordcount_t i;
#if (uECC_WORD_SIZE == 1)
    /* 121665 = 0x01DB41 = 0x41 + 0xDB*256 + 0x01*65536.
       Use strictly constant-time 8x8 -> 16 hardware multiplies (no 32-bit ___lmul on PIC18). */
    uint8_t c0 = 0, c1 = 0, c2 = 0;
    for (i = 0; i < 32; ++i) {
        uint8_t v = a[i];
        uint16_t s0 = (uint16_t)(uECC_MUL_WORD(v, (uint8_t)0x41u) + c0);
        uint16_t s1 = (uint16_t)(uECC_MUL_WORD(v, (uint8_t)0xDBu) + c1 + (s0 >> 8));
        uint16_t s2 = (uint16_t)((uint16_t)v + c2 + (s1 >> 8));
        r[i] = (uint8_t)s0;
        c0 = (uint8_t)s1;
        c1 = (uint8_t)s2;
        c2 = (uint8_t)(s2 >> 8);
    }
    /* Fold carry = (c0, c1, c2) * 38 (< 4,623,270) into r[0..31]. */
    {
        uint16_t f0 = (uint16_t)uECC_MUL_WORD(c0, (uint8_t)38u);
        uint16_t f1 = (uint16_t)(uECC_MUL_WORD(c1, (uint8_t)38u) + (f0 >> 8));
        uint8_t b0 = (uint8_t)f0;
        uint8_t b1 = (uint8_t)f1;
        uint8_t b2 = (uint8_t)(uECC_MUL_WORD(c2, (uint8_t)38u) + (f1 >> 8));
        uint16_t acc = (uint16_t)r[0] + b0;
        r[0] = (uint8_t)acc;
        acc = (uint16_t)((uint16_t)r[1] + b1 + (acc >> 8));
        r[1] = (uint8_t)acc;
        acc = (uint16_t)((uint16_t)r[2] + b2 + (acc >> 8));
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
        /* 121665 = 2^16 + 0xDB41: keep intermediate <= 0xDB4124BE (< 2^32). */
        uint16_t v = a[i];
        uint32_t p = (uint32_t)uECC_MUL_WORD(v, (uint16_t)0xDB41u) + (uint16_t)carry;
        r[i] = (uint16_t)p;
        carry = (p >> 16) + (uint32_t)v + (carry >> 16);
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
        uint64_t acc = uECC_MUL_WORD(a[i], (uint32_t)121665u) + carry;
        r[i] = (uint32_t)acc;
        carry = (uint32_t)(acc >> 32);
    }
    carry = FE25519_MUL38_SMALL(carry);
    for (i = 0; i < 8; ++i) {
        uint32_t sum = r[i] + carry;
        carry = (uint32_t)uECC_WORD_LT(sum, carry);
        r[i] = sum;
    }
    r[0] += FE25519_BIT_MASK(carry) & 38u;
#else /* uECC_WORD_SIZE == 8 (!SUPPORTS_INT128 or L0) */
    uint64_t carry = 0;
    for (i = 0; i < 4; ++i) {
        uint64_t v = a[i];
        uint64_t p_lo = (uint64_t)(uint32_t)v * 121665ull;
        uint64_t p_hi = (v >> 32) * 121665ull;
        uint64_t mul_lo = p_lo + (p_hi << 32);
        uint64_t mul_hi = (p_hi >> 32) + (uint64_t)uECC_WORD_LT(mul_lo, p_lo);
        uint64_t sum = mul_lo + carry;
        r[i] = sum;
        carry = mul_hi + (uint64_t)uECC_WORD_LT(sum, mul_lo);
    }
    carry = FE25519_MUL38_SMALL(carry);
    for (i = 0; i < 4; ++i) {
        uint64_t sum = r[i] + carry;
        carry = (uint64_t)uECC_WORD_LT(sum, carry);
        r[i] = sum;
    }
    r[0] += FE25519_BIT_MASK(carry) & 38ull;
#endif
}
#endif /* !asm_fe25519_mul121665 */

#if !uECC_X25519_COMB && !asm_fe25519_mul9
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
    /* Split (a[i] * 9) into word-width ops so compilers (e.g. GCC on Thumb-1) cannot
       re-fold ((uint64_t)a[i] << 3) + a[i] into a variable-time __aeabi_lmul helper. */
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t v = a[i];
        uECC_word_t lo = (uECC_word_t)((v << 3) + v);
        uECC_word_t hi = (uECC_word_t)((v >> (uECC_WORD_BITS - 3)) + uECC_WORD_LT(lo, v));
        lo = (uECC_word_t)(lo + carry);
        carry = (uECC_word_t)(hi + uECC_WORD_LT(lo, carry));
        r[i] = lo;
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
#else /* uECC_WORD_SIZE == 8 (!SUPPORTS_INT128 or L0) */
    for (i = 0; i < 4; ++i) {
        uint64_t v = a[i];
        uint64_t lo = v << 3;
        uint64_t hi = v >> 61;
        uint64_t s1 = v + lo;
        uint64_t c1 = (uint64_t)uECC_WORD_LT(s1, v);
        uint64_t s2 = s1 + carry;
        uint64_t c2 = (uint64_t)uECC_WORD_LT(s2, s1);
        r[i] = s2;
        carry = hi + c1 + c2;
    }
    {
        uint64_t fold = FE25519_MUL38_SMALL(carry);
        for (i = 0; i < 4; ++i) {
            uint64_t sum = r[i] + fold;
            fold = (uint64_t)uECC_WORD_LT(sum, fold);
            r[i] = sum;
        }
        r[0] += FE25519_BIT_MASK(fold) & 38ull;
    }
#endif
}
#endif /* !uECC_X25519_COMB && !asm_fe25519_mul9 */

#endif /* fe25519_mul121665 / fe25519_mul9 */
#endif /* uECC_SUPPORTS_x25519 */

#endif /* x86-64 asm vs 64-bit int128 vs embedded/portable */

#if !asm_fe25519_addsub
#define fe25519_addsub(sum, diff, a, b) do { \
    fe25519_add((sum), (a), (b)); \
    fe25519_sub((diff), (a), (b)); \
} while (0)
#endif /* !asm_fe25519_addsub */

/* ---- Field inversion modulo p = 2^255 - 19 (with inv(0) == 0 per RFC 7748) ---- */

#if !uECC_X25519_USE_SAFEGCD || uECC_SUPPORTS_ed25519
uECC_NOINLINE static void fe25519_sq_n(uECC_word_t *out, const uECC_word_t *in, unsigned count) {
    fe25519_sq(out, in);
    while (--count) {
        fe25519_sq(out, out);
    }
}

/* Shared addition chain: computes out250 = z^(2^250 - 1) and optionally out11 = z^11. */
#if uECC_SUPPORTS_ed25519
uECC_NOINLINE
#endif
static void fe25519_pow250m1(uECC_word_t *out250,
                                           uECC_word_t *out11,
                                           const uECC_word_t *z) {
    uECC_word_t t0[uECC_X25519_WORDS];
    uECC_word_t t1[uECC_X25519_WORDS];
    uECC_word_t t2[uECC_X25519_WORDS];
    uECC_word_t t3[uECC_X25519_WORDS];

    fe25519_sq(t0, z);               /* z^2 */
    fe25519_sq_n(t1, t0, 2);         /* z^8 */
    fe25519_mul(t1, t1, z);          /* z^9 */
    fe25519_mul(t0, t0, t1);         /* z^11 */
    if (out11) {
        uECC_vli_set(out11, t0, uECC_X25519_WORDS);
    }
    fe25519_sq(t2, t0);              /* z^22 */
    fe25519_mul(t1, t1, t2);         /* z^(2^5 - 1) */
    fe25519_sq_n(t2, t1, 5);
    fe25519_mul(t1, t2, t1);         /* z^(2^10 - 1) */
    fe25519_sq_n(t2, t1, 10);
    fe25519_mul(t2, t2, t1);         /* z^(2^20 - 1) */
    fe25519_sq_n(t3, t2, 20);
    fe25519_mul(t2, t3, t2);         /* z^(2^40 - 1) */
    fe25519_sq_n(t2, t2, 10);
    fe25519_mul(t1, t2, t1);         /* z^(2^50 - 1) */
    fe25519_sq_n(t2, t1, 50);
    fe25519_mul(t2, t2, t1);         /* z^(2^100 - 1) */
    fe25519_sq_n(t3, t2, 100);
    fe25519_mul(t2, t3, t2);         /* z^(2^200 - 1) */
    fe25519_sq_n(t2, t2, 50);
    fe25519_mul(out250, t2, t1);     /* z^(2^250 - 1) */
}
#endif /* !uECC_X25519_USE_SAFEGCD || uECC_SUPPORTS_ed25519 */

#if uECC_X25519_USE_SAFEGCD

#if uECC_PUB_INV_DISTINCT && uECC_SUPPORTS_ed25519
/* pub == 0: strictly constant-time inversion for secret Z (X25519 / Ed25519 sign; may be
             unblinded if no RNG is set).
   pub != 0: variable-time inversion for public inputs (Ed25519 verify / pubkey conversion). */
uECC_NOINLINE static void fe25519_inv_internal(uECC_word_t *out,
                                               const uECC_word_t *z,
                                               int pub) {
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
    if (pub) {
        vli_modInv_pub(out, zc, p, uECC_X25519_WORDS);
    } else {
        uECC_vli_modInv(out, zc, p, uECC_X25519_WORDS);
    }
}
#define fe25519_inv(out, z)     fe25519_inv_internal((out), (z), 0)
#define fe25519_inv_pub(out, z) fe25519_inv_internal((out), (z), 1)
#else
/* Always constant-time: uECC_SAFEGCD_CT is forced to 1 whenever uECC_X25519_USE_SAFEGCD != 0. */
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
#define fe25519_inv_pub fe25519_inv
#endif

#else /* Constant-time Fermat addition chain: z^(2^255 - 21) (254S + 11M) */

uECC_NOINLINE static void fe25519_inv(uECC_word_t *out, const uECC_word_t *z) {
    uECC_word_t t0[uECC_X25519_WORDS];
    uECC_word_t t2[uECC_X25519_WORDS];

    fe25519_pow250m1(t2, t0, z);
    fe25519_sq_n(t2, t2, 5);
    fe25519_mul(out, t2, t0);        /* z^(2^255 - 21) */
}
#define fe25519_inv_pub fe25519_inv

#endif /* uECC_X25519_USE_SAFEGCD */

#if uECC_SUPPORTS_x25519
/* ---- RFC 7748 Constant-Time Montgomery Ladder ---- */

#if uECC_X25519_PTR_SWAP
uECC_INLINE void fe25519_ptr_cswap(uECC_word_t **a, uECC_word_t **b, uECC_word_t swap) {
    uintptr_t mask = (uintptr_t)-(intptr_t)swap;
    uintptr_t pa = (uintptr_t)(*a);
    uintptr_t pb = (uintptr_t)(*b);
    uintptr_t diff;
    uECC_BARRIER_G(mask);
    diff = (pa ^ pb) & mask;
    *a = (uECC_word_t *)(pa ^ diff);
    *b = (uECC_word_t *)(pb ^ diff);
}
#endif /* uECC_X25519_PTR_SWAP */

#if uECC_X25519_CLAMP_TAIL
uECC_NOINLINE static void x25519_double_step(uECC_word_t *x2,
                                             uECC_word_t *z2,
                                             const uECC_word_t *x_in,
                                             const uECC_word_t *z_in,
                                             uECC_word_t *tmp0,
                                             uECC_word_t *tmp1) {
    fe25519_addsub(tmp0, tmp1, x_in, z_in); /* A = x + z, B = x - z */
    fe25519_sq(x2, tmp0);                   /* AA = A^2 */
    fe25519_sq(z2, tmp1);                   /* BB = B^2 */
    fe25519_sub(tmp0, x2, z2);              /* E = AA - BB */
    fe25519_mul121665(tmp1, tmp0);          /* 121665 * E */
    fe25519_add(tmp1, tmp1, x2);            /* AA + 121665 * E */
    fe25519_mul(x2, x2, z2);                /* x2' = AA * BB */
    fe25519_mul(z2, tmp0, tmp1);            /* z2' = E * (AA + 121665 * E) */
}
#endif /* uECC_X25519_CLAMP_TAIL */

uECC_NOINLINE static void x25519_scalarmult(uint8_t out[32],
                              const uint8_t scalar[32],
                              const uint8_t u_bytes[32]
#if !uECC_X25519_COMB
                              , int base_is_9
#endif
                              ) {
    uint8_t k[32];
    uECC_word_t x1[uECC_X25519_WORDS];
#if uECC_X25519_PTR_SWAP
    uECC_word_t xz0[2 * uECC_X25519_WORDS];
    uECC_word_t xz1[2 * uECC_X25519_WORDS];
    uECC_word_t *pxz0 = xz0;
    uECC_word_t *pxz1 = xz1;
    #define X2_PTR (pxz0)
    #define Z2_PTR (pxz0 + uECC_X25519_WORDS)
    #define X3_PTR (pxz1)
    #define Z3_PTR (pxz1 + uECC_X25519_WORDS)
#else
    uECC_word_t x2[uECC_X25519_WORDS], z2[uECC_X25519_WORDS];
    uECC_word_t x3[uECC_X25519_WORDS], z3[uECC_X25519_WORDS];
    #define X2_PTR (x2)
    #define Z2_PTR (z2)
    #define X3_PTR (x3)
    #define Z3_PTR (z3)
#endif
    uECC_word_t tmp0[uECC_X25519_WORDS], tmp1[uECC_X25519_WORDS];
    uECC_word_t swap;
    int t;
    unsigned i;

    for (i = 0; i < 32; ++i) {
        k[i] = scalar[i];
    }
    k[0] &= 248u;
    k[31] &= 127u;
    k[31] |= 64u;

#if !uECC_X25519_COMB
    if (base_is_9) {
        uECC_vli_clear(X3_PTR, uECC_X25519_WORDS);
        X3_PTR[0] = 9u;
    } else
#endif
    {
        fe25519_from_bytes(x1, u_bytes);
        uECC_vli_set(X3_PTR, x1, uECC_X25519_WORDS);
    }

    if (fe25519_random_z(Z3_PTR)) {
        fe25519_mul(X3_PTR, X3_PTR, Z3_PTR);
    }

#if uECC_X25519_CLAMP_TAIL
    /* Bit 254 is always 1 (clamped): R0 = (x1*z, z) in (X3, Z3) and R1 = 2*P in (X2, Z2),
       matching the state after iteration t = 254 with swap = 1. */
    x25519_double_step(X2_PTR, Z2_PTR, X3_PTR, Z3_PTR, tmp0, tmp1);
    swap = 1u;
    for (t = 253; t >= 3; --t) {
#else
    uECC_vli_set(X2_PTR, Z3_PTR, uECC_X25519_WORDS);
    uECC_vli_clear(Z2_PTR, uECC_X25519_WORDS);
    swap = 0u;
    for (t = 254; t >= 0; --t) {
#endif
        uECC_word_t kt = (uECC_word_t)((k[t >> 3] >> (t & 7)) & 1u);
        swap ^= kt;
#if uECC_X25519_PTR_SWAP
        fe25519_ptr_cswap(&pxz0, &pxz1, swap);
#else
        fe25519_cswap(X2_PTR, X3_PTR, swap);
        fe25519_cswap(Z2_PTR, Z3_PTR, swap);
#endif
        swap = kt;

        fe25519_addsub(tmp0, tmp1, X2_PTR, Z2_PTR); /* A = x2 + z2, B = x2 - z2 */
        fe25519_addsub(X2_PTR, Z2_PTR, X3_PTR, Z3_PTR); /* C = x3 + z3, D = x3 - z3 */
        fe25519_mul(Z3_PTR, Z2_PTR, tmp0);          /* DA = D * A */
        fe25519_mul(X3_PTR, X2_PTR, tmp1);          /* CB = C * B */
        fe25519_sq(X2_PTR, tmp0);                   /* AA = A^2 */
        fe25519_sq(Z2_PTR, tmp1);                   /* BB = B^2 */
        fe25519_addsub(tmp0, tmp1, Z3_PTR, X3_PTR); /* DA + CB, DA - CB */
        fe25519_sq(X3_PTR, tmp0);                   /* x3' = (DA + CB)^2 */
        fe25519_sq(tmp0, tmp1);                     /* (DA - CB)^2 */
#if !uECC_X25519_COMB
        if (base_is_9) {
            fe25519_mul9(Z3_PTR, tmp0);             /* z3' = 9 * (DA - CB)^2 */
        } else
#endif
        {
            fe25519_mul(Z3_PTR, tmp0, x1);          /* z3' = x1 * (DA - CB)^2 */
        }
        fe25519_sub(tmp0, X2_PTR, Z2_PTR);          /* E = AA - BB */
        fe25519_mul121665(tmp1, tmp0);              /* 121665 * E */
        fe25519_add(tmp1, tmp1, X2_PTR);            /* AA + 121665 * E */
        fe25519_mul(X2_PTR, X2_PTR, Z2_PTR);        /* x2' = AA * BB */
        fe25519_mul(Z2_PTR, tmp0, tmp1);            /* z2' = E * (AA + 121665 * E) */
    }

#if uECC_X25519_PTR_SWAP
    fe25519_ptr_cswap(&pxz0, &pxz1, swap);
#else
    fe25519_cswap(X2_PTR, X3_PTR, swap);
    fe25519_cswap(Z2_PTR, Z3_PTR, swap);
#endif

#if uECC_X25519_CLAMP_TAIL
    /* Bits 2, 1, 0 are always 0 (clamped): 3 pure Montgomery doublings. */
    for (i = 0; i < 3; ++i) {
        x25519_double_step(X2_PTR, Z2_PTR, X2_PTR, Z2_PTR, tmp0, tmp1);
    }
#endif

    fe25519_inv(tmp0, Z2_PTR);
    fe25519_mul(X2_PTR, X2_PTR, tmp0);
    fe25519_canonical(X2_PTR);
    fe25519_to_bytes(out, X2_PTR);

    #undef X2_PTR
    #undef Z2_PTR
    #undef X3_PTR
    #undef Z3_PTR
}

#endif /* uECC_SUPPORTS_x25519 */

/* ---- Fixed-base Ed25519 Signed Comb for X25519 / Ed25519 ---- */

#if uECC_X25519_COMB

#if !asm_fe25519_comb_select
static uECC_word_t fe25519_ct_eq_mask(uint8_t a, uint8_t b) {
    uint8_t d = (uint8_t)(a ^ b);
    d |= (uint8_t)(d >> 4);
    d |= (uint8_t)(d >> 2);
    d |= (uint8_t)(d >> 1);
    return (uECC_word_t)((uECC_word_t)(d & 1u) - (uECC_word_t)1u);
}

/* Constant-time select Niels point (yp, ym, d2xy) from tbl[0..PTS-1], then
   conditionally negate it if neg == 1 (swap yp <-> ym, negate d2xy). */
uECC_NOINLINE static void fe25519_comb_select(uECC_word_t *niels_out,
                                              uECC_word_t *tmp,
                                              const uECC_word_t *tbl,
                                              uint8_t idx,
                                              uint8_t neg) {
    uECC_word_t masks[uECC_X25519_COMB_PTS];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    unsigned stride = 3u * uECC_X25519_WORDS;
    unsigned j;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_X25519_COMB_PTS; ++m) {
        uECC_word_t mk = fe25519_ct_eq_mask(m, idx);
        uECC_BARRIER_G(mk);
        masks[m] = mk;
    }
#if (uECC_X25519_COMB_PTS == 16)
#define FE25519_SELC_HI \
    FE25519_SELC_STEP(8)  FE25519_SELC_STEP(9)  FE25519_SELC_STEP(10) FE25519_SELC_STEP(11) \
    FE25519_SELC_STEP(12) FE25519_SELC_STEP(13) FE25519_SELC_STEP(14) FE25519_SELC_STEP(15)
#else
#define FE25519_SELC_HI
#endif
    for (j = 0; j < stride; j += 2) {
        const uECC_word_t *p = tbl + j;
        uECC_word_t mk = masks[0];
        uECC_word_t a0 = (uECC_word_t)(uECC_COMB_READ_WORD(p) & mk);
        uECC_word_t a1 = (uECC_word_t)(uECC_COMB_READ_WORD(p + 1) & mk);
#define FE25519_SELC_STEP(k) \
        p += stride; mk = masks[k]; \
        a0 |= (uECC_word_t)(uECC_COMB_READ_WORD(p) & mk); \
        a1 |= (uECC_word_t)(uECC_COMB_READ_WORD(p + 1) & mk);
        FE25519_SELC_STEP(1) FE25519_SELC_STEP(2) FE25519_SELC_STEP(3)
        FE25519_SELC_STEP(4) FE25519_SELC_STEP(5) FE25519_SELC_STEP(6) FE25519_SELC_STEP(7)
        FE25519_SELC_HI
#undef FE25519_SELC_STEP
        niels_out[j] = a0;
        niels_out[j + 1] = a1;
    }
#undef FE25519_SELC_HI

    /* Negate Niels point (yp, ym, d2xy) -> (ym, yp, -d2xy) when neg == 1. */
    fe25519_cswap(niels_out, niels_out + uECC_X25519_WORDS, (uECC_word_t)neg);
    uECC_vli_clear(tmp, uECC_X25519_WORDS);
    fe25519_sub(tmp, tmp, niels_out + 2u * uECC_X25519_WORDS);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < uECC_X25519_WORDS; ++j) {
        uECC_word_t *d = niels_out + 2u * uECC_X25519_WORDS + j;
        *d ^= (uECC_word_t)((*d ^ tmp[j]) & nmask);
    }
}
#endif /* !asm_fe25519_comb_select */

#endif /* uECC_X25519_COMB */

#if uECC_X25519_COMB || uECC_SUPPORTS_ed25519
/* Extended twisted Edwards doubling (a = -1): 3M + 4S (4M + 4S when need_T). */
uECC_NOINLINE static void ed25519_ge_dbl(uECC_word_t *X,
                                         uECC_word_t *Y,
                                         uECC_word_t *Z,
                                         uECC_word_t *T,
                                         uECC_word_t *t0,
                                         uECC_word_t *t1,
                                         uECC_word_t *t2,
                                         int need_T) {
    fe25519_sq(t0, X);                 /* XX = X^2 */
    fe25519_sq(t1, Y);                 /* YY = Y^2 */
    fe25519_add(t2, X, Y);             /* A = X + Y */
    fe25519_sq(X, t2);                 /* AA = A^2 */
    fe25519_sq(t2, Z);                 /* Z^2 */
    fe25519_add(t2, t2, t2);           /* B = 2*Z^2 */
    fe25519_addsub(Y, Z, t1, t0);      /* Y3 = YY + XX, Z3 = YY - XX */
    fe25519_sub(t0, X, Y);             /* X3 = AA - Y3 */
    fe25519_sub(t1, t2, Z);            /* T3 = B - Z3 */
    fe25519_mul(X, t0, t1);            /* X' = X3 * T3 */
    if (need_T) {
        fe25519_mul(T, t0, Y);         /* T' = X3 * Y3 */
    }
    fe25519_mul(Y, Y, Z);              /* Y' = Y3 * Z3 */
    fe25519_mul(Z, Z, t1);             /* Z' = Z3 * T3 */
}

/* Extended twisted Edwards mixed Niels addition: 7M (6M if !need_T, 5M if !need_T && !need_X). */
uECC_NOINLINE static void ed25519_ge_add_niels(uECC_word_t *X,
                                               uECC_word_t *Y,
                                               uECC_word_t *Z,
                                               uECC_word_t *T,
                                               const uECC_word_t *niels,
                                               uECC_word_t *t0,
                                               uECC_word_t *t1,
                                               uECC_word_t *t2,
                                               int need_T,
                                               int need_X) {
    fe25519_addsub(t0, t1, Y, X);      /* t0 = Y + X, t1 = Y - X */
    fe25519_mul(t0, t0, niels);        /* B = (Y + X) * yp */
    fe25519_mul(t1, t1, niels + uECC_X25519_WORDS); /* A = (Y - X) * ym */
    fe25519_mul(t2, T, niels + 2u * uECC_X25519_WORDS); /* C = T * 2*d*x*y */
    fe25519_add(T, Z, Z);              /* D = 2 * Z */
    fe25519_addsub(Y, X, t0, t1);      /* Y = H = B + A, X = E = B - A */
    fe25519_addsub(t0, t1, T, t2);     /* t0 = G = D + C, t1 = F = D - C */
    if (need_T) {
        fe25519_mul(T, X, Y);          /* T' = E * H */
    }
    if (need_X) {
        fe25519_mul(X, X, t1);         /* X' = E * F */
    }
    fe25519_mul(Y, t0, Y);             /* Y' = G * H */
    fe25519_mul(Z, t1, t0);            /* Z' = F * G */
}

#endif /* uECC_X25519_COMB || uECC_SUPPORTS_ed25519 */

#if uECC_X25519_COMB
/* Constant-time fixed-base Ed25519 scalar multiplication: (X:Y:Z) = [scalar]B
   for any 255-bit scalar 0 <= scalar < 2^255 when uECC_SUPPORTS_ed25519 is enabled,
   or any even 255-bit scalar (clamped X25519 scalars) otherwise. */
#if uECC_SUPPORTS_ed25519
uECC_NOINLINE
#endif
static void ed25519_scalarmult_base_comb(uECC_word_t *X,
                                                       uECC_word_t *Y,
                                                       uECC_word_t *Z,
                                                       const uint8_t scalar[32],
                                                       int need_X) {
    uint8_t m[33];
    uECC_word_t T[uECC_X25519_WORDS];
    uECC_word_t niels[3 * uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    int j, t, i;
    unsigned u;
    const int b = uECC_X25519_COMB_D / uECC_X25519_COMB_TABLES;
#if uECC_SUPPORTS_ed25519
    uECC_word_t is_even = (uECC_word_t)((scalar[0] & 1u) ^ 1u);
#endif

    /* Form signed-binary encoding m = (scalar >> 1) | 2^(wd - 1) representing the odd
       scalar k' = 2*(scalar >> 1) + 1 = scalar + is_even. */
    for (u = 0; u < 31; ++u) {
        m[u] = (uint8_t)((scalar[u] >> 1) | (scalar[u + 1] << 7));
    }
    m[31] = (uint8_t)((scalar[31] & 0x7Fu) >> 1);
    m[32] = 0;
#if (uECC_X25519_COMB_TEETH == 4)
    m[31] |= 0x80u; /* bit 255 = 1 */
#else /* uECC_X25519_COMB_TEETH == 5, d = 52 -> wd - 1 = 259 */
    m[32] |= 0x08u; /* bit 259 = 1 */
#endif

    /* Identity point (0 : z : z : 0) with random projective Z if an RNG is set. */
    uECC_vli_clear(X, uECC_X25519_WORDS);
    (void)fe25519_random_z(Z);
    uECC_vli_set(Y, Z, uECC_X25519_WORDS);
    uECC_vli_clear(T, uECC_X25519_WORDS);

    for (j = b - 1; j >= 0; --j) {
        if (j < b - 1) {
            ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2, 1);
        }
        for (t = 0; t < uECC_X25519_COMB_TABLES; ++t) {
            int col = j + t * b;
            int top_pos = col + (uECC_X25519_COMB_TEETH - 1) * uECC_X25519_COMB_D;
            uint8_t neg = (uint8_t)(((m[top_pos >> 3] >> (top_pos & 7)) & 1u) ^ 1u);
            uint8_t idx = 0;
            const uECC_word_t *tbl = x25519_comb_table +
                (unsigned)t * (unsigned)uECC_X25519_COMB_PTS * 3u * uECC_X25519_WORDS;
            int need_T = (t != uECC_X25519_COMB_TABLES - 1) || (j == 0);

            for (i = 0; i < uECC_X25519_COMB_TEETH - 1; ++i) {
                int pos = col + i * uECC_X25519_COMB_D;
                uint8_t bit = (uint8_t)((m[pos >> 3] >> (pos & 7)) & 1u);
                idx |= (uint8_t)((bit ^ neg) << i);
            }
            fe25519_comb_select(niels, t0, tbl, idx, neg);
            ed25519_ge_add_niels(X, Y, Z, T, niels, t0, t1, t2, need_T, 1);
        }
    }

    /* Adjust [scalar + is_even]B -> [scalar]B by adding (-B if is_even else O) when Ed25519 is
       enabled, or unconditionally adding -B for X25519-only builds (clamped scalars are even). */
#if uECC_SUPPORTS_ed25519
    {
        uECC_word_t mask = (uECC_word_t)0 - is_even;
        uECC_BARRIER_G(mask);
        for (u = 0; u < 3u * uECC_X25519_WORDS; ++u) {
            uECC_word_t id_w = (u == 0 || u == (unsigned)uECC_X25519_WORDS) ? (uECC_word_t)1u : (uECC_word_t)0u;
            uECC_word_t nb_w = uECC_COMB_READ_WORD(x25519_comb_neg_B + u);
            niels[u] = (uECC_word_t)((nb_w & mask) | (id_w & (uECC_word_t)~mask));
        }
    }
#else
    for (u = 0; u < 3u * uECC_X25519_WORDS; ++u) {
        niels[u] = uECC_COMB_READ_WORD(x25519_comb_neg_B + u);
    }
#endif
    ed25519_ge_add_niels(X, Y, Z, T, niels, t0, t1, t2, 0, need_X);
}

#if uECC_SUPPORTS_x25519
uECC_NOINLINE static void x25519_scalarmult_base(uint8_t out[32], const uint8_t scalar[32]) {
    uint8_t k[32];
    uECC_word_t X[uECC_X25519_WORDS], Y[uECC_X25519_WORDS], Z[uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    unsigned u;

    for (u = 0; u < 32; ++u) {
        k[u] = scalar[u];
    }
    k[0] &= 248u;
    k[31] &= 127u;
    k[31] |= 64u;

    ed25519_scalarmult_base_comb(X, Y, Z, k, 0);

    /* Birational map Ed25519 (Y:Z) -> Curve25519 u = (Z + Y) / (Z - Y). */
    fe25519_addsub(t0, t1, Z, Y);
    fe25519_inv(t2, t1);
    fe25519_mul(t0, t0, t2);
    fe25519_canonical(t0);
    fe25519_to_bytes(out, t0);
}
#endif /* uECC_SUPPORTS_x25519 */
#endif /* uECC_X25519_COMB */

/* Generate 32 random bytes for an X25519 or Ed25519 private key, failing closed if no RNG
   is set, if the RNG fails, or if a broken RNG outputs all zeros. */
static int c25519_gen_random_key(uint8_t *private_key) {
    uint8_t nz = 0;
    unsigned i;
    if (!g_rng_function || !g_rng_function(private_key, 32u)) {
        return 0;
    }
    for (i = 0; i < 32u; ++i) {
        nz |= private_key[i];
    }
    return nz != 0;
}

#if uECC_SUPPORTS_x25519
/* ---- Public X25519 API ---- */

void uECC_x25519_public_key(const uint8_t *private_key, uint8_t *public_key) {
#if uECC_X25519_COMB
    x25519_scalarmult_base(public_key, private_key);
#else
    x25519_scalarmult(public_key, private_key, 0, 1);
#endif
}

int uECC_x25519_make_key(uint8_t *public_key, uint8_t *private_key) {
    if (!c25519_gen_random_key(private_key)) {
        return 0;
    }
#if uECC_X25519_COMB
    x25519_scalarmult_base(public_key, private_key);
#else
    x25519_scalarmult(public_key, private_key, 0, 1);
#endif
    return 1;
}

int uECC_x25519_shared_secret(const uint8_t *public_key,
                              const uint8_t *private_key,
                              uint8_t *secret) {
    uint8_t diff = 0;
    unsigned i;
#if uECC_X25519_COMB
    x25519_scalarmult(secret, private_key, public_key);
#else
    x25519_scalarmult(secret, private_key, public_key, 0);
#endif
    /* Constant-time all-zero check (RFC 7748 Section 6.1). */
    for (i = 0; i < 32; ++i) {
        diff |= secret[i];
    }
    diff |= (uint8_t)(diff >> 4);
    diff |= (uint8_t)(diff >> 2);
    diff |= (uint8_t)(diff >> 1);
    return (int)(diff & 1u);
}

#endif /* uECC_SUPPORTS_x25519 */

#if uECC_SUPPORTS_ed25519
#include "ed25519.inc"
#endif /* uECC_SUPPORTS_ed25519 */

#endif /* _UECC_X25519_H_ */
