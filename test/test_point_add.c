/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Unit tests for uECC_point_add() (under uECC_ENABLE_VLI_API=1) across all
   enabled Weierstrass curves, covering identity, inverse, doubling, distinct
   addition, commutativity, associativity, aliasing, x == 0 points, and
   consistency with uECC_point_mult(). */

#include "uECC_vli.h"

#include <stdio.h>
#include <string.h>

#if uECC_ENABLE_VLI_API

#define TEST_MAX_WORDS 48

static int pt_equal(const uECC_word_t *a, const uECC_word_t *b, wordcount_t nw) {
    return uECC_vli_equal(a, b, (wordcount_t)(2 * nw)) != 0;
}

static int pt_is_zero(const uECC_word_t *a, wordcount_t nw) {
    return uECC_vli_isZero(a, (wordcount_t)(2 * nw)) != 0;
}

static void pt_negate(uECC_word_t *out, const uECC_word_t *pt, uECC_Curve curve) {
    wordcount_t nw = (wordcount_t)uECC_curve_num_words(curve);
    uECC_vli_set(out, pt, nw);
    if (uECC_vli_isZero(pt + nw, nw)) {
        uECC_vli_clear(out + nw, nw);
    } else {
        uECC_vli_sub(out + nw, uECC_curve_p(curve), pt + nw, nw);
    }
}

static void set_small_scalar(uECC_word_t *s, uECC_word_t v, wordcount_t nnw) {
    uECC_vli_clear(s, nnw);
    s[0] = v;
}

static int test_curve_point_add(const char *name, uECC_Curve curve) {
    wordcount_t nw = (wordcount_t)uECC_curve_num_words(curve);
    wordcount_t nnw = (wordcount_t)uECC_curve_num_n_words(curve);
    const uECC_word_t *G = uECC_curve_G(curve);
    const uECC_word_t *n = uECC_curve_n(curve);
    uECC_word_t O[TEST_MAX_WORDS * 2];
    uECC_word_t negG[TEST_MAX_WORDS * 2];
    uECC_word_t G2[TEST_MAX_WORDS * 2], G3[TEST_MAX_WORDS * 2], G4[TEST_MAX_WORDS * 2];
    uECC_word_t G5[TEST_MAX_WORDS * 2], G7[TEST_MAX_WORDS * 2], G10[TEST_MAX_WORDS * 2];
    uECC_word_t tmp1[TEST_MAX_WORDS * 2], tmp2[TEST_MAX_WORDS * 2], ref[TEST_MAX_WORDS * 2];
    uECC_word_t k[TEST_MAX_WORDS], k1[TEST_MAX_WORDS], k2[TEST_MAX_WORDS], ks[TEST_MAX_WORDS];
    uECC_word_t P[TEST_MAX_WORDS * 2], Q[TEST_MAX_WORDS * 2];
    unsigned step;

    uECC_vli_clear(O, (wordcount_t)(2 * nw));
    pt_negate(negG, G, curve);

    /* 1. Identity cases */
    uECC_point_add(tmp1, O, O, curve);
    if (!pt_is_zero(tmp1, nw)) { printf("FAIL %s: O+O != O\n", name); return 0; }
    uECC_point_add(tmp1, O, G, curve);
    if (!pt_equal(tmp1, G, nw)) { printf("FAIL %s: O+G != G\n", name); return 0; }
    uECC_point_add(tmp1, G, O, curve);
    if (!pt_equal(tmp1, G, nw)) { printf("FAIL %s: G+O != G\n", name); return 0; }
    uECC_point_add(tmp1, O, negG, curve);
    if (!pt_equal(tmp1, negG, nw)) { printf("FAIL %s: O+(-G) != -G\n", name); return 0; }

    /* 2. Inverse cases */
    uECC_point_add(tmp1, G, negG, curve);
    if (!pt_is_zero(tmp1, nw)) { printf("FAIL %s: G+(-G) != O\n", name); return 0; }
    uECC_point_add(tmp1, negG, G, curve);
    if (!pt_is_zero(tmp1, nw)) { printf("FAIL %s: (-G)+G != O\n", name); return 0; }

    /* 3. Doubling & small multiples vs uECC_point_mult */
    uECC_point_add(G2, G, G, curve);
    if (!uECC_valid_point(G2, curve)) { printf("FAIL %s: 2G invalid\n", name); return 0; }
    set_small_scalar(k, 2, nnw);
    uECC_point_mult(ref, G, k, curve);
    if (!pt_equal(G2, ref, nw)) { printf("FAIL %s: G+G != 2G\n", name); return 0; }

    uECC_point_add(G3, G2, G, curve);
    uECC_point_add(tmp1, G, G2, curve);
    set_small_scalar(k, 3, nnw);
    uECC_point_mult(ref, G, k, curve);
    if (!pt_equal(G3, ref, nw) || !pt_equal(tmp1, ref, nw)) {
        printf("FAIL %s: G+2G / 2G+G != 3G\n", name);
        return 0;
    }

    uECC_point_add(G4, G2, G2, curve);
    uECC_point_add(tmp1, G3, G, curve);
    set_small_scalar(k, 4, nnw);
    uECC_point_mult(ref, G, k, curve);
    if (!pt_equal(G4, ref, nw) || !pt_equal(tmp1, ref, nw)) {
        printf("FAIL %s: 2G+2G / 3G+G != 4G\n", name);
        return 0;
    }

    uECC_point_add(G5, G2, G3, curve);
    uECC_point_add(G7, G3, G4, curve);
    uECC_point_add(tmp1, G4, G3, curve);
    set_small_scalar(k, 7, nnw);
    uECC_point_mult(ref, G, k, curve);
    if (!pt_equal(G7, ref, nw) || !pt_equal(tmp1, ref, nw)) {
        printf("FAIL %s: 3G+4G commutativity\n", name);
        return 0;
    }

    /* 4. Associativity: (2G + 3G) + 5G == 2G + (3G + 5G) == 10G */
    uECC_point_add(tmp1, G2, G3, curve);
    uECC_point_add(tmp1, tmp1, G5, curve);
    uECC_point_add(tmp2, G3, G5, curve);
    uECC_point_add(tmp2, G2, tmp2, curve);
    set_small_scalar(k, 10, nnw);
    uECC_point_mult(G10, G, k, curve);
    if (!pt_equal(tmp1, G10, nw) || !pt_equal(tmp2, G10, nw)) {
        printf("FAIL %s: associativity\n", name);
        return 0;
    }

    /* 5. Aliasing: result == P, result == Q, result == P == Q, identity & inverse */
    uECC_vli_set(tmp1, G3, (wordcount_t)(2 * nw));
    uECC_point_add(tmp1, tmp1, G4, curve);
    if (!pt_equal(tmp1, G7, nw)) { printf("FAIL %s: alias result==P\n", name); return 0; }

    uECC_vli_set(tmp1, G4, (wordcount_t)(2 * nw));
    uECC_point_add(tmp1, G3, tmp1, curve);
    if (!pt_equal(tmp1, G7, nw)) { printf("FAIL %s: alias result==Q\n", name); return 0; }

    uECC_vli_set(tmp1, G2, (wordcount_t)(2 * nw));
    uECC_point_add(tmp1, tmp1, tmp1, curve);
    if (!pt_equal(tmp1, G4, nw)) { printf("FAIL %s: alias result==P==Q\n", name); return 0; }

    uECC_vli_set(tmp1, G3, (wordcount_t)(2 * nw));
    uECC_point_add(tmp1, tmp1, O, curve);
    if (!pt_equal(tmp1, G3, nw)) { printf("FAIL %s: alias result==P+O\n", name); return 0; }

    uECC_vli_set(tmp1, G3, (wordcount_t)(2 * nw));
    uECC_point_add(tmp1, O, tmp1, curve);
    if (!pt_equal(tmp1, G3, nw)) { printf("FAIL %s: alias result==O+Q\n", name); return 0; }

    pt_negate(tmp2, G3, curve);
    uECC_vli_set(tmp1, G3, (wordcount_t)(2 * nw));
    uECC_point_add(tmp1, tmp1, tmp2, curve);
    if (!pt_is_zero(tmp1, nw)) { printf("FAIL %s: alias result==P+(-P)\n", name); return 0; }

    /* 6. Special x == 0 point (if b is a quadratic residue mod p) */
#if uECC_SUPPORT_COMPRESSED_POINT
    {
        uECC_word_t Px0[TEST_MAX_WORDS * 2];
        uECC_vli_clear(Px0, nw);
        uECC_vli_set(Px0 + nw, uECC_curve_b(curve), nw);
        uECC_vli_mod_sqrt(Px0 + nw, curve);
        if (uECC_valid_point(Px0, curve)) {
            /* Px0 + (-Px0) == O, (Px0 + G) + (-G) == Px0, Px0 + Px0 is valid */
            pt_negate(tmp2, Px0, curve);
            uECC_point_add(tmp1, Px0, tmp2, curve);
            if (!pt_is_zero(tmp1, nw)) { printf("FAIL %s: x=0 inverse\n", name); return 0; }
            uECC_point_add(tmp1, Px0, G, curve);
            uECC_point_add(tmp1, tmp1, negG, curve);
            if (!pt_equal(tmp1, Px0, nw)) { printf("FAIL %s: x=0 roundtrip\n", name); return 0; }
            uECC_point_add(tmp1, Px0, Px0, curve);
            if (!uECC_valid_point(tmp1, curve)) { printf("FAIL %s: x=0 double\n", name); return 0; }
        }
    }
#endif

    /* 7. Deterministic multi-scalar consistency: k1*G + k2*G == ((k1 + k2) mod n)*G */
    for (step = 0; step < 16u; ++step) {
        uECC_word_t s1 = (uECC_word_t)(3u + step * 7u);
        uECC_word_t s2 = (uECC_word_t)(5u + step * 11u);
        if (step == 0u) {
            /* Force k1 + k2 == n => O */
            set_small_scalar(k1, 17, nnw);
            uECC_vli_sub(k2, n, k1, nnw);
            uECC_point_mult(P, G, k1, curve);
            uECC_point_mult(Q, G, k2, curve);
            uECC_point_add(tmp1, P, Q, curve);
            if (!pt_is_zero(tmp1, nw)) {
                printf("FAIL %s: k*G + (n-k)*G != O\n", name);
                return 0;
            }
            continue;
        }
        if (step == 1u) {
            /* Force k1 + k2 > n (wrap around n, avoiding edge scalars 0,1,n-2,n-1) */
            set_small_scalar(k, 23, nnw);
            uECC_vli_sub(k1, n, k, nnw);
            set_small_scalar(k2, 40, nnw);
        } else if (step == 2u) {
            /* Equal scalars => doubling */
            set_small_scalar(k1, 29, nnw);
            set_small_scalar(k2, 29, nnw);
        } else {
            set_small_scalar(k1, s1, nnw);
            set_small_scalar(k2, s2, nnw);
        }
        uECC_vli_modAdd(ks, k1, k2, n, nnw);
        uECC_point_mult(P, G, k1, curve);
        uECC_point_mult(Q, G, k2, curve);
        uECC_point_add(tmp1, P, Q, curve);
        uECC_point_mult(ref, G, ks, curve);
        if (!pt_equal(tmp1, ref, nw)) {
            printf("FAIL %s: k1*G + k2*G mismatch at step %u\n", name, step);
            return 0;
        }
    }

    return 1;
}
#endif /* uECC_ENABLE_VLI_API */

int main(void) {
    int ok = 1;
#if uECC_ENABLE_VLI_API
#if uECC_SUPPORTS_secp160r1
    ok &= test_curve_point_add("secp160r1", uECC_secp160r1());
#endif
#if uECC_SUPPORTS_secp192r1
    ok &= test_curve_point_add("secp192r1", uECC_secp192r1());
#endif
#if uECC_SUPPORTS_secp224r1
    ok &= test_curve_point_add("secp224r1", uECC_secp224r1());
#endif
#if uECC_SUPPORTS_secp256r1
    ok &= test_curve_point_add("secp256r1", uECC_secp256r1());
#endif
#if uECC_SUPPORTS_secp256k1
    ok &= test_curve_point_add("secp256k1", uECC_secp256k1());
#endif
#if uECC_SUPPORTS_secp384r1
    ok &= test_curve_point_add("secp384r1", uECC_secp384r1());
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    ok &= test_curve_point_add("brainpoolP256r1", uECC_brainpoolP256r1());
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    ok &= test_curve_point_add("brainpoolP384r1", uECC_brainpoolP384r1());
#endif
#endif /* uECC_ENABLE_VLI_API */
    if (!ok) {
        printf("Point add tests FAILED\n");
        return 1;
    }
    printf("Point add tests PASSED\n");
    return 0;
}
