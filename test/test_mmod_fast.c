/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Regression test for uECC_vli_mmod_fast() (including uECC_MMOD_COMPACT=1 on
   secp160r1 and secp256k1 — audit finding H1): compares fast modular reduction
   against generic uECC_vli_mmod() on targeted carry/borrow boundary vectors,
   multiples of p (verifying result == p is reduced to 0), extreme edge values,
   and deterministic pseudorandom products < p^2 across all enabled curves. */

#include "uECC_vli.h"

#include <stdio.h>
#include <string.h>

#if uECC_ENABLE_VLI_API

#define TEST_MAX_WORDS 48

static uint32_t g_prng = 0x9e3779b9u;

static uint32_t next_u32(void) {
    g_prng ^= g_prng << 13;
    g_prng ^= g_prng >> 17;
    g_prng ^= g_prng << 5;
    return g_prng;
}

static int check_mmod_vec(const char *name,
                          const char *label,
                          const uECC_word_t *prod_in,
                          uECC_Curve curve) {
    wordcount_t nw = (wordcount_t)uECC_curve_num_words(curve);
    const uECC_word_t *p = uECC_curve_p(curve);
    uECC_word_t prod_fast[2 * TEST_MAX_WORDS];
    uECC_word_t prod_ref[2 * TEST_MAX_WORDS];
    uECC_word_t got[TEST_MAX_WORDS];
    uECC_word_t exp[TEST_MAX_WORDS];

    uECC_vli_set(prod_fast, prod_in, (wordcount_t)(2 * nw));
    uECC_vli_set(prod_ref, prod_in, (wordcount_t)(2 * nw));

    uECC_vli_mmod_fast(got, prod_fast, curve);
    uECC_vli_mmod(exp, prod_ref, p, nw);

    if (uECC_vli_cmp(p, got, nw) != 1) {
        printf("FAIL %s (%s): result >= p (not reduced)\n", name, label);
        return 0;
    }
    if (!uECC_vli_equal(got, exp, nw)) {
        printf("FAIL %s (%s): uECC_vli_mmod_fast != uECC_vli_mmod\n", name, label);
        return 0;
    }
    return 1;
}

static int check_be_prod(const char *name,
                         const char *label,
                         const uint8_t *prod_be,
                         int prod_bytes,
                         uECC_Curve curve) {
    uECC_word_t prod[2 * TEST_MAX_WORDS];
    wordcount_t nw = (wordcount_t)uECC_curve_num_words(curve);
    uECC_vli_clear(prod, (wordcount_t)(2 * nw));
    uECC_vli_bytesToNative(prod, prod_be, prod_bytes);
    return check_mmod_vec(name, label, prod, curve);
}

static int test_curve_mmod(const char *name, uECC_Curve curve) {
    wordcount_t nw = (wordcount_t)uECC_curve_num_words(curve);
    const uECC_word_t *p = uECC_curve_p(curve);
    uECC_word_t prod[2 * TEST_MAX_WORDS];
    uECC_word_t a[TEST_MAX_WORDS], b[TEST_MAX_WORDS];
    uECC_word_t one[TEST_MAX_WORDS];
    unsigned iter;

    uECC_vli_clear(one, nw);
    one[0] = 1u;

    /* 1. product == 0 */
    uECC_vli_clear(prod, (wordcount_t)(2 * nw));
    if (!check_mmod_vec(name, "zero", prod, curve)) return 0;

    /* 2. product == p (must reduce to 0, catches '>' vs '>=' bug) */
    uECC_vli_clear(prod, (wordcount_t)(2 * nw));
    uECC_vli_set(prod, p, nw);
    if (!check_mmod_vec(name, "p", prod, curve)) return 0;

    /* 3. product == p - 1 */
    uECC_vli_clear(prod, (wordcount_t)(2 * nw));
    uECC_vli_sub(prod, p, one, nw);
    if (!check_mmod_vec(name, "p-1", prod, curve)) return 0;

    /* 4. product == p + 1 */
    uECC_vli_clear(prod, (wordcount_t)(2 * nw));
    prod[nw] = uECC_vli_add(prod, p, one, nw);
    if (!check_mmod_vec(name, "p+1", prod, curve)) return 0;

    /* 5. product == 2*p and 2*p - 1 and 2*p + 1 */
    uECC_vli_clear(prod, (wordcount_t)(2 * nw));
    prod[nw] = uECC_vli_add(prod, p, p, nw);
    if (!check_mmod_vec(name, "2p", prod, curve)) return 0;

    /* 6. product == (p - 1)^2 and (p - 1) * (p - 2) */
    uECC_vli_sub(a, p, one, nw);
    uECC_vli_mult(prod, a, a, nw);
    if (!check_mmod_vec(name, "(p-1)^2", prod, curve)) return 0;

    uECC_vli_sub(b, a, one, nw);
    uECC_vli_mult(prod, a, b, nw);
    if (!check_mmod_vec(name, "(p-1)*(p-2)", prod, curve)) return 0;

    /* 7. product == p * (p - 1) (exact multiple of p near top of range -> must return 0) */
    uECC_vli_mult(prod, p, a, nw);
    if (!check_mmod_vec(name, "p*(p-1)", prod, curve)) return 0;

    /* 8. product == 2^N - 1 (all-ones within curve bit width, zero high half; >= p) */
    {
        unsigned top_bits = uECC_curve_num_bits(curve) - (unsigned)(nw - 1) * (unsigned)uECC_WORD_SIZE * 8u;
        uECC_word_t top_mask = (top_bits >= (unsigned)uECC_WORD_SIZE * 8u)
                                   ? (uECC_word_t)(~(uECC_word_t)0u)
                                   : (((uECC_word_t)1u << top_bits) - (uECC_word_t)1u);
        uECC_vli_clear(prod, (wordcount_t)(2 * nw));
        for (iter = 0; iter < (unsigned)nw; ++iter) {
            prod[iter] = (uECC_word_t)(~(uECC_word_t)0u);
        }
        prod[nw - 1] &= top_mask;
        if (!check_mmod_vec(name, "2^N-1", prod, curve)) return 0;
    }

    /* 9. Random products a * b with 0 <= a, b < p (plus skewed high-bit values) */
    for (iter = 0; iter < 256u; ++iter) {
        wordcount_t w;
        for (w = 0; w < nw; ++w) {
            uECC_word_t r1 = (uECC_word_t)next_u32();
            uECC_word_t r2 = (uECC_word_t)next_u32();
#if uECC_WORD_SIZE == 8
            r1 |= (uECC_word_t)next_u32() << 32;
            r2 |= (uECC_word_t)next_u32() << 32;
#endif
            if ((iter & 3u) == 0u) {
                r1 |= (uECC_word_t)(~(uECC_word_t)0u) >> 1;
                r2 |= (uECC_word_t)(~(uECC_word_t)0u) >> 1;
            }
            a[w] = r1;
            b[w] = r2;
        }
        {
            unsigned top_bits = uECC_curve_num_bits(curve) - (unsigned)(nw - 1) * (unsigned)uECC_WORD_SIZE * 8u;
            uECC_word_t top_mask = (top_bits >= (unsigned)uECC_WORD_SIZE * 8u)
                                       ? (uECC_word_t)(~(uECC_word_t)0u)
                                       : (((uECC_word_t)1u << top_bits) - (uECC_word_t)1u);
            a[nw - 1] &= top_mask;
            b[nw - 1] &= top_mask;
        }
        while (uECC_vli_cmp(p, a, nw) != 1) {
            uECC_vli_sub(a, a, p, nw);
        }
        while (uECC_vli_cmp(p, b, nw) != 1) {
            uECC_vli_sub(b, b, p, nw);
        }
        uECC_vli_mult(prod, a, b, nw);
        if (!check_mmod_vec(name, "rand_ab", prod, curve)) return 0;
    }

    return 1;
}

int main(void) {
    int ok = 1;

#if uECC_SUPPORTS_secp160r1
    {
        /* H1 targeted vectors for secp160r1: folded sum in [2^160 + p, 2^161 - 1]
           (carry == 1, result >= p -> sub returns borrow 0). */
        static const uint8_t P160_H1_A[40] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0xffu, 0xffu, 0xffu, 0xfcu, 0x00u, 0x00u, 0x00u, 0x07u, 0xffu, 0xffu, 0xffu, 0xf0u, 0x00u, 0x00u, 0x00u, 0x1fu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu
        };
        static const uint8_t P160_H1_B[40] = {
            0x00u, 0x00u, 0x00u, 0x03u, 0xffu, 0xffu, 0xffu, 0xf8u, 0x00u, 0x00u, 0x00u, 0x0fu, 0xffu, 0xffu, 0xffu, 0xe0u, 0x00u, 0x00u, 0x00u, 0x3fu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0x7fu, 0xffu, 0xffu, 0xfeu
        };
        ok &= check_be_prod("secp160r1", "H1_carry1_ge_p_A", P160_H1_A, 40, uECC_secp160r1());
        ok &= check_be_prod("secp160r1", "H1_carry1_ge_p_B", P160_H1_B, 40, uECC_secp160r1());
        ok &= test_curve_mmod("secp160r1", uECC_secp160r1());
    }
#endif
#if uECC_SUPPORTS_secp192r1
    ok &= test_curve_mmod("secp192r1", uECC_secp192r1());
#endif
#if uECC_SUPPORTS_secp224r1
    ok &= test_curve_mmod("secp224r1", uECC_secp224r1());
#endif
#if uECC_SUPPORTS_secp256r1
    ok &= test_curve_mmod("secp256r1", uECC_secp256r1());
#endif
#if uECC_SUPPORTS_secp256k1
    {
        /* H1 targeted vectors for secp256k1: folded sum in [2^256 + p, 2^257 - 1]
           (carry == 1, result >= p -> sub returns borrow 0). */
        static const uint8_t K256_H1_A[64] = {
            0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xfcu, 0x2fu, 0x00u, 0x0eu, 0x90u, 0xa0u, 0xc8u, 0x6au, 0x0au, 0x63u, 0x23u, 0x4eu, 0x5bu, 0xa6u, 0x41u, 0xf4u, 0x3au, 0x7eu, 0x4au, 0xecu, 0xc4u, 0x04u, 0x0eu, 0x67u, 0xecu, 0x85u, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu
        };
        static const uint8_t K256_H1_B[64] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0xffu, 0xffu, 0xf8u, 0x5eu, 0x00u, 0x1du, 0x21u, 0x41u, 0x90u, 0xd4u, 0x14u, 0xc6u, 0x46u, 0x9cu, 0xb7u, 0x4cu, 0x83u, 0xe8u, 0x74u, 0xfcu, 0x95u, 0xd9u, 0x88u, 0x08u, 0x1cu, 0xcfu, 0xd9u, 0x0au, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu, 0xffu, 0xffu, 0xfcu, 0x2eu
        };
        /* H6 targeted vector for secp256k1: upper half near 2^256 - 1 so
           mmod_fold_secp256k1() exercises c = acc + a7 >= 2^32 (c_hi = 1). */
        static const uint8_t K256_H6_C32[64] = {
            0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu,
            0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu,
            0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x03u, 0xd1u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xfcu, 0x2fu
        };
        ok &= check_be_prod("secp256k1", "H1_carry1_ge_p_A", K256_H1_A, 64, uECC_secp256k1());
        ok &= check_be_prod("secp256k1", "H1_carry1_ge_p_B", K256_H1_B, 64, uECC_secp256k1());
        ok &= check_be_prod("secp256k1", "H6_c_ge_2p32", K256_H6_C32, 64, uECC_secp256k1());
        ok &= test_curve_mmod("secp256k1", uECC_secp256k1());
    }
#endif
#if uECC_SUPPORTS_secp384r1
    ok &= test_curve_mmod("secp384r1", uECC_secp384r1());
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    ok &= test_curve_mmod("brainpoolP256r1", uECC_brainpoolP256r1());
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    ok &= test_curve_mmod("brainpoolP384r1", uECC_brainpoolP384r1());
#endif

    if (!ok) {
        printf("test_mmod_fast FAILED\n");
        return 1;
    }
    printf("test_mmod_fast OK\n");
    return 0;
}

#else
int main(void) {
    printf("Skipping test_mmod_fast (uECC_ENABLE_VLI_API=0)\n");
    return 0;
}
#endif
