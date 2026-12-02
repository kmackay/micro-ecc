/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */
/* Regression tests for the public uECC_VLI_API (uECC_ENABLE_VLI_API=1):
   - Exported uECC_MAX_WORDS macro in uECC_vli.h
   - Safe handling of num_words <= 0 (-128, -1, 0) and num_words > uECC_MAX_WORDS
     across all VLI operations with guard canaries (catches wild jumps, OOB writes,
     stack overflows, and signed int8_t wrap-around)
   - Non-curve sizes 1 .. uECC_MAX_WORDS for add, sub, rshift1, mult, square,
     modAdd, modSub, mmod, modMult, modSquare, modInv, cmp, equal, isZero, etc.
   - Edge cases: negative bit in testBit, mod == 0 in mmod, even/zero mod and
     num_words == 1 in modInv (s30 len >= 2, s14 1-byte read), leading zero words
     and top <= 1 in uECC_generate_random_int, num_bytes >= 128 in nativeToBytes. */

#include "uECC.h"
#include "uECC_vli.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !uECC_ENABLE_VLI_API
int main(void) {
    printf("uECC_ENABLE_VLI_API is 0; skipping test_vli_api.\n");
    return 0;
}
#else

#ifndef uECC_MAX_WORDS
#error "uECC_vli.h must export uECC_MAX_WORDS"
#endif

static uint32_t g_prng = 0x12345678u;
static int det_rng(uint8_t *dest, unsigned size) {
    unsigned i;
    for (i = 0; i < size; ++i) {
        g_prng = g_prng * 1664525u + 1013904223u;
        dest[i] = (uint8_t)(g_prng >> 16);
    }
    return 1;
}

static uECC_word_t canary_word(void) {
    return (uECC_word_t)(~(uECC_word_t)0u) ^ (uECC_word_t)0x5Au;
}

static void fill_canary(uECC_word_t *buf, int total) {
    int i;
    uECC_word_t c = canary_word();
    for (i = 0; i < total; ++i) {
        buf[i] = c;
    }
}

static int check_canary(const uECC_word_t *buf, int from, int to) {
    int i;
    uECC_word_t c = canary_word();
    for (i = from; i < to; ++i) {
        if (buf[i] != c) {
            return 0;
        }
    }
    return 1;
}

static void ref_mult(uECC_word_t *out, const uECC_word_t *a, const uECC_word_t *b, int nw) {
    int i, j;
    for (i = 0; i < 2 * nw; ++i) {
        out[i] = 0;
    }
    for (i = 0; i < nw; ++i) {
        uECC_word_t carry = 0;
        for (j = 0; j < nw; ++j) {
            /* Word-size-agnostic exact multiply-accumulate via half-words. */
            const unsigned half = uECC_WORD_BITS / 2;
            const uECC_word_t lo_mask = ((uECC_word_t)1u << half) - 1u;
            uECC_word_t a0 = a[i] & lo_mask, a1 = a[i] >> half;
            uECC_word_t b0 = b[j] & lo_mask, b1 = b[j] >> half;
            uECC_word_t p00 = a0 * b0;
            uECC_word_t p01 = a0 * b1;
            uECC_word_t p10 = a1 * b0;
            uECC_word_t p11 = a1 * b1;
            uECC_word_t mid = (p00 >> half) + (p01 & lo_mask) + (p10 & lo_mask);
            uECC_word_t lo = (p00 & lo_mask) | (mid << half);
            uECC_word_t hi = p11 + (p01 >> half) + (p10 >> half) + (mid >> half);
            uECC_word_t s1 = (uECC_word_t)(out[i + j] + lo);
            uECC_word_t c1 = (uECC_word_t)(s1 < lo);
            uECC_word_t s2 = (uECC_word_t)(s1 + carry);
            uECC_word_t c2 = (uECC_word_t)(s2 < carry);
            out[i + j] = s2;
            carry = (uECC_word_t)(hi + c1 + c2);
        }
        out[i + nw] = carry;
    }
}

static int ref_cmp(const uECC_word_t *a, const uECC_word_t *b, int nw) {
    int i;
    for (i = nw - 1; i >= 0; --i) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return -1;
    }
    return 0;
}

static uECC_word_t ref_add(uECC_word_t *r, const uECC_word_t *a, const uECC_word_t *b, int nw) {
    uECC_word_t c = 0;
    int i;
    for (i = 0; i < nw; ++i) {
        uECC_word_t s1 = (uECC_word_t)(a[i] + b[i]);
        uECC_word_t c1 = (uECC_word_t)(s1 < a[i]);
        uECC_word_t s2 = (uECC_word_t)(s1 + c);
        uECC_word_t c2 = (uECC_word_t)(s2 < s1);
        r[i] = s2;
        c = (uECC_word_t)(c1 + c2);
    }
    return c;
}

static uECC_word_t ref_sub(uECC_word_t *r, const uECC_word_t *a, const uECC_word_t *b, int nw) {
    uECC_word_t br = 0;
    int i;
    for (i = 0; i < nw; ++i) {
        uECC_word_t d1 = (uECC_word_t)(a[i] - b[i]);
        uECC_word_t b1 = (uECC_word_t)(a[i] < b[i]);
        uECC_word_t d2 = (uECC_word_t)(d1 - br);
        uECC_word_t b2 = (uECC_word_t)(d1 < br);
        r[i] = d2;
        br = (uECC_word_t)(b1 + b2);
    }
    return br;
}

static int test_max_words_export(void) {
    if (uECC_MAX_WORDS <= 0 || uECC_MAX_WORDS > 48) {
        fprintf(stderr, "FAIL: unexpected uECC_MAX_WORDS=%d\n", (int)uECC_MAX_WORDS);
        return 0;
    }
#if uECC_SUPPORTS_secp160r1
    if (uECC_curve_num_words(uECC_secp160r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_secp160r1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_secp192r1
    if (uECC_curve_num_words(uECC_secp192r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_secp192r1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_secp224r1
    if (uECC_curve_num_words(uECC_secp224r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_secp224r1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_secp256r1
    if (uECC_curve_num_words(uECC_secp256r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_secp256r1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_secp256k1
    if (uECC_curve_num_words(uECC_secp256k1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_secp256k1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_secp384r1
    if (uECC_curve_num_words(uECC_secp384r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_secp384r1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    if (uECC_curve_num_words(uECC_brainpoolP256r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_brainpoolP256r1()) > uECC_MAX_WORDS) return 0;
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (uECC_curve_num_words(uECC_brainpoolP384r1()) > uECC_MAX_WORDS ||
        uECC_curve_num_n_words(uECC_brainpoolP384r1()) > uECC_MAX_WORDS) return 0;
#endif
    return 1;
}

static int test_nonpositive_num_words(void) {
    static const wordcount_t bad_lens[] = {0, -1, -2, -128};
    uECC_word_t a[4], b[4], m[4], out[8], prod[8];
    size_t k;

    fill_canary(a, 4);
    fill_canary(b, 4);
    fill_canary(m, 4);
    fill_canary(out, 8);
    fill_canary(prod, 8);
    a[1] = 0x11;
    b[1] = 0x22;
    m[1] = 0x33;

    /* Negative bit index in uECC_vli_testBit must return 0 safely. */
    if (uECC_vli_testBit(&a[1], -1) != 0) return 0;
    if (uECC_vli_testBit(&a[1], -100) != 0) return 0;
    if (uECC_vli_testBit(&a[1], (bitcount_t)-32768) != 0) return 0;

    for (k = 0; k < sizeof(bad_lens) / sizeof(bad_lens[0]); ++k) {
        wordcount_t nw = bad_lens[k];
        fill_canary(out, 8);
        fill_canary(prod, 8);

        uECC_vli_clear(&out[2], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: clear nw=%d\n", nw); return 0; }

        if (uECC_vli_isZero(&a[1], nw) != 1) { fprintf(stderr, "FAIL: isZero nw=%d\n", nw); return 0; }
        if (uECC_vli_numBits(&a[1], nw) != 0) { fprintf(stderr, "FAIL: numBits nw=%d\n", nw); return 0; }

        uECC_vli_set(&out[2], &a[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: set nw=%d\n", nw); return 0; }

        if (uECC_vli_equal(&a[1], &b[1], nw) != 1) { fprintf(stderr, "FAIL: equal nw=%d\n", nw); return 0; }
        if (uECC_vli_cmp(&a[1], &b[1], nw) != 0) { fprintf(stderr, "FAIL: cmp nw=%d\n", nw); return 0; }

        uECC_vli_rshift1(&out[2], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: rshift1 nw=%d\n", nw); return 0; }

        if (uECC_vli_add(&out[2], &a[1], &b[1], nw) != 0) { fprintf(stderr, "FAIL: add ret nw=%d\n", nw); return 0; }
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: add canary nw=%d\n", nw); return 0; }

        if (uECC_vli_sub(&out[2], &a[1], &b[1], nw) != 0) { fprintf(stderr, "FAIL: sub ret nw=%d\n", nw); return 0; }
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: sub canary nw=%d\n", nw); return 0; }

        uECC_vli_mult(&out[2], &a[1], &b[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: mult canary nw=%d\n", nw); return 0; }

        uECC_vli_square(&out[2], &a[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: square canary nw=%d\n", nw); return 0; }

        uECC_vli_modAdd(&out[2], &a[1], &b[1], &m[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: modAdd canary nw=%d\n", nw); return 0; }

        uECC_vli_modSub(&out[2], &a[1], &b[1], &m[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: modSub canary nw=%d\n", nw); return 0; }

        uECC_vli_mmod(&out[2], &prod[2], &m[1], nw);
        if (!check_canary(out, 0, 8) || !check_canary(prod, 0, 8)) {
            fprintf(stderr, "FAIL: mmod canary nw=%d\n", nw);
            return 0;
        }

        uECC_vli_modMult(&out[2], &a[1], &b[1], &m[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: modMult canary nw=%d\n", nw); return 0; }

        uECC_vli_modSquare(&out[2], &a[1], &m[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: modSquare canary nw=%d\n", nw); return 0; }

        uECC_vli_modInv(&out[2], &a[1], &m[1], nw);
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: modInv canary nw=%d\n", nw); return 0; }

        if (uECC_generate_random_int(&out[2], &m[1], nw) != 0) {
            fprintf(stderr, "FAIL: generate_random_int ret nw=%d\n", nw);
            return 0;
        }
        if (!check_canary(out, 0, 8)) { fprintf(stderr, "FAIL: generate_random_int canary nw=%d\n", nw); return 0; }
    }
    return 1;
}

static int test_over_max_words(void) {
    enum { OVER = uECC_MAX_WORDS + 2, BUF = OVER + 4, PBUF = 2 * OVER + 4 };
    uECC_word_t a[BUF], b[BUF], m[BUF], out[BUF], ref[BUF], prod[PBUF], pref[PBUF];
    wordcount_t nw = (wordcount_t)(uECC_MAX_WORDS + 1);
    int i;

    fill_canary(a, BUF);
    fill_canary(b, BUF);
    fill_canary(m, BUF);
    fill_canary(out, BUF);
    fill_canary(prod, PBUF);

    for (i = 0; i < nw; ++i) {
        a[2 + i] = (uECC_word_t)(0x11u + (unsigned)i * 3u);
        b[2 + i] = (uECC_word_t)(0x07u + (unsigned)i * 5u);
        m[2 + i] = (uECC_word_t)(~(uECC_word_t)0u);
    }
    m[2] |= 1u;

    /* Scratch-free functions must work accurately at uECC_MAX_WORDS + 1 without OOB. */
    uECC_vli_set(&out[2], &a[2], nw);
    if (!check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) return 0;
    if (!uECC_vli_equal(&out[2], &a[2], nw)) return 0;
    if (uECC_vli_cmp(&out[2], &a[2], nw) != 0) return 0;

    out[2 + nw - 1] ^= 1u;
    if (uECC_vli_equal(&out[2], &a[2], nw)) return 0;
    if (uECC_vli_cmp(&out[2], &a[2], nw) != ref_cmp(&out[2], &a[2], nw)) {
        fprintf(stderr, "FAIL: cmp at MAX+1\n");
        return 0;
    }
    if (uECC_vli_cmp(&a[2], &out[2], nw) != ref_cmp(&a[2], &out[2], nw)) {
        fprintf(stderr, "FAIL: cmp rev at MAX+1\n");
        return 0;
    }

    uECC_vli_clear(&out[2], nw);
    if (!check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) return 0;
    if (!uECC_vli_isZero(&out[2], nw)) return 0;
    out[2 + nw - 1] = 1u;
    if (uECC_vli_isZero(&out[2], nw)) return 0;

    /* add / sub / rshift1 at MAX+1 */
    {
        uECC_word_t c_got = uECC_vli_add(&out[2], &a[2], &b[2], nw);
        uECC_word_t c_ref = ref_add(ref, &a[2], &b[2], nw);
        if (c_got != c_ref || memcmp(&out[2], ref, (size_t)nw * sizeof(uECC_word_t)) != 0 ||
            !check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: add at MAX+1\n");
            return 0;
        }
    }
    {
        uECC_word_t b_got = uECC_vli_sub(&out[2], &b[2], &a[2], nw);
        uECC_word_t b_ref = ref_sub(ref, &b[2], &a[2], nw);
        if (b_got != b_ref || memcmp(&out[2], ref, (size_t)nw * sizeof(uECC_word_t)) != 0 ||
            !check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: sub at MAX+1\n");
            return 0;
        }
    }
    {
        uECC_vli_set(&out[2], &a[2], nw);
        uECC_vli_rshift1(&out[2], nw);
        if (!check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) return 0;
        for (i = 0; i < nw; ++i) {
            uECC_word_t hi = (i + 1 < nw) ? (uECC_word_t)(a[2 + i + 1] << (uECC_WORD_BITS - 1)) : 0u;
            uECC_word_t exp = (uECC_word_t)((a[2 + i] >> 1) | hi);
            if (out[2 + i] != exp) { fprintf(stderr, "FAIL: rshift1 at MAX+1\n"); return 0; }
        }
    }
    /* mult / square at MAX+1 */
    uECC_vli_mult(&prod[2], &a[2], &b[2], nw);
    ref_mult(pref, &a[2], &b[2], nw);
    if (memcmp(&prod[2], pref, (size_t)(2 * nw) * sizeof(uECC_word_t)) != 0 ||
        !check_canary(prod, 0, 2) || !check_canary(prod, 2 + 2 * nw, PBUF)) {
        fprintf(stderr, "FAIL: mult at MAX+1\n");
        return 0;
    }
    uECC_vli_square(&prod[2], &a[2], nw);
    ref_mult(pref, &a[2], &a[2], nw);
    if (memcmp(&prod[2], pref, (size_t)(2 * nw) * sizeof(uECC_word_t)) != 0 ||
        !check_canary(prod, 0, 2) || !check_canary(prod, 2 + 2 * nw, PBUF)) {
        fprintf(stderr, "FAIL: square at MAX+1\n");
        return 0;
    }

    /* Fixed-scratch functions MUST safely no-op (or return 0) when num_words > uECC_MAX_WORDS. */
    fill_canary(out, BUF);
    fill_canary(prod, PBUF);
    uECC_vli_modAdd(&out[2], &a[2], &b[2], &m[2], nw);
    if (!check_canary(out, 0, BUF)) { fprintf(stderr, "FAIL: modAdd > MAX\n"); return 0; }

    uECC_vli_modSub(&out[2], &a[2], &b[2], &m[2], nw);
    if (!check_canary(out, 0, BUF)) { fprintf(stderr, "FAIL: modSub > MAX\n"); return 0; }

    uECC_vli_mmod(&out[2], &prod[2], &m[2], nw);
    if (!check_canary(out, 0, BUF) || !check_canary(prod, 0, PBUF)) {
        fprintf(stderr, "FAIL: mmod > MAX\n");
        return 0;
    }

    uECC_vli_modMult(&out[2], &a[2], &b[2], &m[2], nw);
    if (!check_canary(out, 0, BUF)) { fprintf(stderr, "FAIL: modMult > MAX\n"); return 0; }

    uECC_vli_modSquare(&out[2], &a[2], &m[2], nw);
    if (!check_canary(out, 0, BUF)) { fprintf(stderr, "FAIL: modSquare > MAX\n"); return 0; }

    uECC_vli_modInv(&out[2], &a[2], &m[2], nw);
    if (!check_canary(out, 0, BUF)) { fprintf(stderr, "FAIL: modInv > MAX\n"); return 0; }

    if (uECC_generate_random_int(&out[2], &m[2], nw) != 0 || !check_canary(out, 0, BUF)) {
        fprintf(stderr, "FAIL: generate_random_int > MAX\n");
        return 0;
    }
    return 1;
}

static int test_all_valid_sizes(void) {
    enum { MAXW = uECC_MAX_WORDS, BUF = MAXW + 4, PBUF = 2 * MAXW + 4 };
    uECC_word_t a[BUF], b[BUF], m[BUF], out[BUF], out2[BUF], ref[BUF], prod[PBUF], pref[PBUF];
    wordcount_t nw;
    int i;

    for (nw = 1; nw <= MAXW; ++nw) {
        fill_canary(a, BUF);
        fill_canary(b, BUF);
        fill_canary(m, BUF);
        fill_canary(out, BUF);
        fill_canary(out2, BUF);
        fill_canary(prod, PBUF);

        /* Construct an odd modulus m with top bit set, and a, b < m. */
        for (i = 0; i < nw; ++i) {
            m[2 + i] = (uECC_word_t)(~(uECC_word_t)0u);
            a[2 + i] = (uECC_word_t)((unsigned)(i + 1) * 0x13u + 0x5Au);
            b[2 + i] = (uECC_word_t)((unsigned)(i + 1) * 0x29u + 0xA5u);
        }
        /* Pick an odd modulus smaller than 2^(nw*W) - 1 so a, b < m easily. */
        m[2] = (uECC_word_t)(~(uECC_word_t)0u - 4u); /* odd */
        a[2 + nw - 1] &= (uECC_word_t)(~(uECC_word_t)0u >> 1);
        b[2 + nw - 1] &= (uECC_word_t)(~(uECC_word_t)0u >> 1);
        if (uECC_vli_isZero(&a[2], nw)) a[2] = 3u;
        if (uECC_vli_isZero(&b[2], nw)) b[2] = 5u;

        /* add & sub (out-of-place and in-place) */
        if (uECC_vli_add(&out[2], &a[2], &b[2], nw) != ref_add(ref, &a[2], &b[2], nw) ||
            memcmp(&out[2], ref, (size_t)nw * sizeof(uECC_word_t)) != 0 ||
            !check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: add nw=%d\n", nw);
            return 0;
        }
        if (uECC_vli_sub(&out[2], &a[2], &b[2], nw) != ref_sub(ref, &a[2], &b[2], nw) ||
            memcmp(&out[2], ref, (size_t)nw * sizeof(uECC_word_t)) != 0 ||
            !check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: sub nw=%d\n", nw);
            return 0;
        }

        /* rshift1 */
        uECC_vli_set(&out[2], &a[2], nw);
        uECC_vli_rshift1(&out[2], nw);
        if (!check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) return 0;
        for (i = 0; i < nw; ++i) {
            uECC_word_t hi = (i + 1 < nw) ? (uECC_word_t)(a[2 + i + 1] << (uECC_WORD_BITS - 1)) : 0u;
            if (out[2 + i] != (uECC_word_t)((a[2 + i] >> 1) | hi)) {
                fprintf(stderr, "FAIL: rshift1 nw=%d\n", nw);
                return 0;
            }
        }

        /* mult & square */
        uECC_vli_mult(&prod[2], &a[2], &b[2], nw);
        ref_mult(pref, &a[2], &b[2], nw);
        if (memcmp(&prod[2], pref, (size_t)(2 * nw) * sizeof(uECC_word_t)) != 0 ||
            !check_canary(prod, 0, 2) || !check_canary(prod, 2 + 2 * nw, PBUF)) {
            fprintf(stderr, "FAIL: mult nw=%d\n", nw);
            return 0;
        }
        uECC_vli_square(&prod[2], &a[2], nw);
        ref_mult(pref, &a[2], &a[2], nw);
        if (memcmp(&prod[2], pref, (size_t)(2 * nw) * sizeof(uECC_word_t)) != 0 ||
            !check_canary(prod, 0, 2) || !check_canary(prod, 2 + 2 * nw, PBUF)) {
            fprintf(stderr, "FAIL: square nw=%d\n", nw);
            return 0;
        }
        /* H12 regression: left == right aliasing in uECC_vli_mult and self-aliasing add/sub */
        fill_canary(prod, PBUF);
        uECC_vli_mult(&prod[2], &a[2], &a[2], nw);
        if (memcmp(&prod[2], pref, (size_t)(2 * nw) * sizeof(uECC_word_t)) != 0 ||
            !check_canary(prod, 0, 2) || !check_canary(prod, 2 + 2 * nw, PBUF)) {
            fprintf(stderr, "FAIL: mult(a,a) alias nw=%d\n", nw);
            return 0;
        }
        uECC_vli_set(&out[2], &a[2], nw);
        if (uECC_vli_add(&out[2], &out[2], &out[2], nw) != ref_add(ref, &a[2], &a[2], nw) ||
            memcmp(&out[2], ref, (size_t)nw * sizeof(uECC_word_t)) != 0 ||
            !check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: add(a,a,a) alias nw=%d\n", nw);
            return 0;
        }
        if (uECC_vli_sub(&out[2], &out[2], &out[2], nw) != 0 ||
            !uECC_vli_isZero(&out[2], nw) ||
            !check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: sub(a,a,a) alias nw=%d\n", nw);
            return 0;
        }

        /* modAdd & modSub: verify (a + b) - b == a (mod m) and high-carry wrap case (m-1)+(m-1) == m-2 */
        uECC_vli_modAdd(&out[2], &a[2], &b[2], &m[2], nw);
        if (!check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) return 0;
        if (uECC_vli_cmp(&out[2], &m[2], nw) >= 0) {
            fprintf(stderr, "FAIL: modAdd >= mod nw=%d\n", nw);
            return 0;
        }
        uECC_vli_modSub(&out2[2], &out[2], &b[2], &m[2], nw);
        if (!check_canary(out2, 0, 2) || !check_canary(out2, 2 + nw, BUF)) return 0;
        if (!uECC_vli_equal(&out2[2], &a[2], nw)) {
            fprintf(stderr, "FAIL: modAdd/modSub roundtrip nw=%d\n", nw);
            return 0;
        }
        /* Wrap-carry modAdd: (m - 1) + (m - 1) mod m == m - 2 */
        uECC_vli_set(&out[2], &m[2], nw);
        out[2] -= 1u;
        uECC_vli_modAdd(&out2[2], &out[2], &out[2], &m[2], nw);
        out[2] -= 1u;
        if (!uECC_vli_equal(&out2[2], &out[2], nw)) {
            fprintf(stderr, "FAIL: modAdd wrap carry nw=%d\n", nw);
            return 0;
        }
        /* Borrow modSub: 0 - 1 mod m == m - 1 */
        uECC_vli_clear(&out[2], nw);
        uECC_vli_clear(&out2[2], nw);
        out2[2] = 1u;
        uECC_vli_modSub(&out[2], &out[2], &out2[2], &m[2], nw);
        uECC_vli_set(&out2[2], &m[2], nw);
        out2[2] -= 1u;
        if (!uECC_vli_equal(&out[2], &out2[2], nw)) {
            fprintf(stderr, "FAIL: modSub borrow nw=%d\n", nw);
            return 0;
        }

        /* modInv + modMult + modSquare: use odd modulus m = 2^(nw*W) - 5 or small prime 251 / 65521;
           pick a = 2 (always coprime to odd m >= 3): 2 * inv(2) % m == 1! */
        uECC_vli_clear(&out[2], nw);
        out[2] = 2u;
        uECC_vli_modInv(&out2[2], &out[2], &m[2], nw);
        if (!check_canary(out2, 0, 2) || !check_canary(out2, 2 + nw, BUF)) return 0;
        uECC_vli_modMult(&out[2], &out[2], &out2[2], &m[2], nw);
        if (!check_canary(out, 0, 2) || !check_canary(out, 2 + nw, BUF)) return 0;
        if (out[2] != 1u) {
            fprintf(stderr, "FAIL: modInv(2) nw=%d (got low word 0x%llx)\n",
                    nw, (unsigned long long)out[2]);
            return 0;
        }
        for (i = 1; i < nw; ++i) {
            if (out[2 + i] != 0u) {
                fprintf(stderr, "FAIL: modInv(2) upper word nw=%d\n", nw);
                return 0;
            }
        }
        /* modInv(0) -> 0 */
        uECC_vli_clear(&out[2], nw);
        uECC_vli_modInv(&out2[2], &out[2], &m[2], nw);
        if (!uECC_vli_isZero(&out2[2], nw)) {
            fprintf(stderr, "FAIL: modInv(0) nw=%d\n", nw);
            return 0;
        }
        /* modInv with even modulus -> clears to 0 without hanging */
        m[2] &= ~(uECC_word_t)1u;
        out[2] = 1u;
        uECC_vli_modInv(&out2[2], &out[2], &m[2], nw);
        if (!uECC_vli_isZero(&out2[2], nw)) {
            fprintf(stderr, "FAIL: modInv even mod nw=%d\n", nw);
            return 0;
        }
        /* mmod with mod == 0 -> clears to 0 safely */
        uECC_vli_clear(&m[2], nw);
        uECC_vli_clear(&prod[2], (wordcount_t)(2 * nw));
        prod[2] = 7u;
        uECC_vli_mmod(&out2[2], &prod[2], &m[2], nw);
        if (!uECC_vli_isZero(&out2[2], nw) || !check_canary(out2, 0, 2) || !check_canary(out2, 2 + nw, BUF)) {
            fprintf(stderr, "FAIL: mmod zero mod nw=%d\n", nw);
            return 0;
        }
        /* modSquare vs modMult(a, a) */
        m[2] = 251u; /* small odd prime fits in 1 byte */
        uECC_vli_clear(&out[2], nw);
        out[2] = 19u;
        uECC_vli_modSquare(&out2[2], &out[2], &m[2], nw);
        uECC_vli_modMult(&ref[0], &out[2], &out[2], &m[2], nw);
        if (!uECC_vli_equal(&out2[2], ref, nw) || out2[2] != (19u * 19u) % 251u) {
            fprintf(stderr, "FAIL: modSquare small prime nw=%d\n", nw);
            return 0;
        }
    }
    return 1;
}

static int test_edge_cases(void) {
    /* 1. uECC_vli_modInv on exact 1-byte buffer (catches s14_setup 1-byte OOB read under ASan!) */
    {
        uECC_word_t *one_in = (uECC_word_t *)malloc(sizeof(uECC_word_t));
        uECC_word_t *one_mod = (uECC_word_t *)malloc(sizeof(uECC_word_t));
        uECC_word_t *one_out = (uECC_word_t *)malloc(sizeof(uECC_word_t));
        if (!one_in || !one_mod || !one_out) return 0;
        *one_mod = 251u;
        *one_in = 7u;
        uECC_vli_modInv(one_out, one_in, one_mod, 1);
        /* 7 * 36 = 252 == 1 (mod 251) */
        if (*one_out != 36u) {
            fprintf(stderr, "FAIL: 1-word heap modInv(7, 251) got %llu\n",
                    (unsigned long long)*one_out);
            free(one_in); free(one_mod); free(one_out);
            return 0;
        }
        free(one_in);
        free(one_mod);
        free(one_out);
    }

    /* 2. uECC_generate_random_int edge cases: top=0, top=1, top=2, and leading zero words
       (catches shift-count UB under UBSan when top has leading zero words). */
    {
        uECC_word_t top[uECC_MAX_WORDS + 2];
        uECC_word_t rnd[uECC_MAX_WORDS + 2];
        wordcount_t nw = uECC_MAX_WORDS;
        int trial;

        fill_canary(top, uECC_MAX_WORDS + 2);
        fill_canary(rnd, uECC_MAX_WORDS + 2);
        uECC_vli_clear(&top[1], nw);
        if (uECC_generate_random_int(&rnd[1], &top[1], nw) != 0) {
            fprintf(stderr, "FAIL: random_int top=0 should fail\n");
            return 0;
        }
        top[1] = 1u;
        if (uECC_generate_random_int(&rnd[1], &top[1], nw) != 0) {
            fprintf(stderr, "FAIL: random_int top=1 should fail\n");
            return 0;
        }
        /* top = 2 -> only valid result is 1 (with leading zero words if nw > 1) */
        top[1] = 2u;
        if (!uECC_generate_random_int(&rnd[1], &top[1], nw)) {
            fprintf(stderr, "FAIL: random_int top=2 failed\n");
            return 0;
        }
        if (rnd[1] != 1u || !uECC_vli_isZero(&rnd[2], (wordcount_t)(nw - 1)) ||
            !check_canary(rnd, 0, 1) || !check_canary(rnd, 1 + nw, uECC_MAX_WORDS + 2)) {
            fprintf(stderr, "FAIL: random_int top=2 wrong value\n");
            return 0;
        }
        /* top = 0x7F in low word, all upper words 0 */
        top[1] = 0x7Fu;
        for (trial = 0; trial < 16; ++trial) {
            if (!uECC_generate_random_int(&rnd[1], &top[1], nw)) {
                fprintf(stderr, "FAIL: random_int leading-zero top failed\n");
                return 0;
            }
            if (uECC_vli_isZero(&rnd[1], nw) || uECC_vli_cmp(&rnd[1], &top[1], nw) >= 0) {
                fprintf(stderr, "FAIL: random_int out of range\n");
                return 0;
            }
        }
    }

    /* 3. uECC_vli_nativeToBytes / bytesToNative with num_bytes = 130 (>= 128 catches W=1 int8_t overflow)
       and num_bytes <= 0. */
    {
        uint8_t bytes_in[134], bytes_out[134];
        uECC_word_t native[134];
        int i;
        memset(bytes_in, 0xA5, sizeof(bytes_in));
        memset(bytes_out, 0xA5, sizeof(bytes_out));
        fill_canary(native, 134);

        uECC_vli_nativeToBytes(&bytes_out[2], 0, &native[2]);
        uECC_vli_nativeToBytes(&bytes_out[2], -1, &native[2]);
        uECC_vli_bytesToNative(&native[2], &bytes_in[2], 0);
        uECC_vli_bytesToNative(&native[2], &bytes_in[2], -5);
        if (!check_canary(native, 0, 134) || bytes_out[2] != 0xA5) {
            fprintf(stderr, "FAIL: nativeToBytes/bytesToNative <= 0\n");
            return 0;
        }

        for (i = 0; i < 130; ++i) {
            bytes_in[2 + i] = (uint8_t)((i * 37 + 11) & 0xFF);
        }
        uECC_vli_bytesToNative(&native[2], &bytes_in[2], 130);
        uECC_vli_nativeToBytes(&bytes_out[2], 130, &native[2]);
        if (memcmp(&bytes_in[2], &bytes_out[2], 130) != 0 ||
            bytes_out[0] != 0xA5 || bytes_out[1] != 0xA5 ||
            bytes_out[132] != 0xA5 || bytes_out[133] != 0xA5) {
            fprintf(stderr, "FAIL: nativeToBytes/bytesToNative 130-byte roundtrip\n");
            return 0;
        }
    }

    /* 4. Large mult/square (nw = 65: 2*nw - 1 = 129 > 127 catches int8_t loop overflow in C/x64) */
    {
        uECC_word_t a[67], b[67], prod[134], ref[130];
        int i;
        fill_canary(a, 67);
        fill_canary(b, 67);
        fill_canary(prod, 134);
        for (i = 0; i < 65; ++i) {
            a[1 + i] = (uECC_word_t)(i + 1);
            b[1 + i] = (uECC_word_t)(65 - i);
        }
        uECC_vli_mult(&prod[2], &a[1], &b[1], 65);
        ref_mult(ref, &a[1], &b[1], 65);
        if (memcmp(&prod[2], ref, 130 * sizeof(uECC_word_t)) != 0 ||
            !check_canary(prod, 0, 2) || !check_canary(prod, 132, 134)) {
            fprintf(stderr, "FAIL: mult nw=65\n");
            return 0;
        }
        uECC_vli_square(&prod[2], &a[1], 65);
        ref_mult(ref, &a[1], &a[1], 65);
        if (memcmp(&prod[2], ref, 130 * sizeof(uECC_word_t)) != 0 ||
            !check_canary(prod, 0, 2) || !check_canary(prod, 132, 134)) {
            fprintf(stderr, "FAIL: square nw=65\n");
            return 0;
        }
    }
    return 1;
}

int main(void) {
    uECC_set_rng(det_rng);
    if (!test_max_words_export()) { fprintf(stderr, "test_max_words_export FAILED\n"); return 1; }
    if (!test_nonpositive_num_words()) { fprintf(stderr, "test_nonpositive_num_words FAILED\n"); return 1; }
    if (!test_over_max_words()) { fprintf(stderr, "test_over_max_words FAILED\n"); return 1; }
    if (!test_all_valid_sizes()) { fprintf(stderr, "test_all_valid_sizes FAILED\n"); return 1; }
    if (!test_edge_cases()) { fprintf(stderr, "test_edge_cases FAILED\n"); return 1; }
    printf("All VLI API tests passed (uECC_WORD_SIZE=%d, uECC_MAX_WORDS=%d).\n",
           (int)uECC_WORD_SIZE, (int)uECC_MAX_WORDS);
    return 0;
}
#endif /* uECC_ENABLE_VLI_API */
