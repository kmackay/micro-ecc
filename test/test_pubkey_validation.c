/* Regression tests for H2:
 *  - Public-key validation & secret wiping on failure in uECC_shared_secret()
 *  - Public-key validation in uECC_verify()
 *  - Checked point decompression (prefix, x < p, quadratic residuosity, wiping) in uECC_decompress()
 *  - Deterministic, constant-time mod_sqrt_secp224r1() on edge inputs (0, 1, p - 1) and valid points
 *    with y = +/-1 and y = +/-sqrt(-1).
 */

#include "uECC.h"
#if uECC_ENABLE_VLI_API
#include "uECC_vli.h"
#endif

#include <stdio.h>
#include <stdint.h>
#include <string.h>

static uint64_t g_rng_state = 0x517cc1b727220a95ULL;

static int det_rng(uint8_t *dest, unsigned size) {
    unsigned i;
    for (i = 0; i < size; ++i) {
        uint64_t x = g_rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        g_rng_state = x;
        dest[i] = (uint8_t)((x * 2685821657736338717ULL) >> 56);
    }
    return 1;
}

static int g_failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static int is_all_zero(const uint8_t *buf, unsigned len) {
    unsigned i;
    for (i = 0; i < len; ++i) {
        if (buf[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static void be_to_api(uint8_t *dst, const uint8_t *src_be, unsigned len) {
    unsigned i;
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
    for (i = 0; i < len; ++i) {
        dst[i] = src_be[len - 1u - i];
    }
#else
    for (i = 0; i < len; ++i) {
        dst[i] = src_be[i];
    }
#endif
}

static void api_to_be(uint8_t *dst_be, const uint8_t *src, unsigned len) {
    be_to_api(dst_be, src, len);
}

static unsigned add_be(uint8_t *out, const uint8_t *a, const uint8_t *b, unsigned len) {
    unsigned carry = 0;
    int i;
    for (i = (int)len - 1; i >= 0; --i) {
        unsigned s = (unsigned)a[i] + (unsigned)b[i] + carry;
        out[i] = (uint8_t)s;
        carry = s >> 8;
    }
    return carry;
}

#if uECC_SUPPORTS_secp224r1 && uECC_SUPPORT_COMPRESSED_POINT
static void sub_be(uint8_t *out, const uint8_t *a, const uint8_t *b, unsigned len) {
    int borrow = 0;
    int i;
    for (i = (int)len - 1; i >= 0; --i) {
        int d = (int)a[i] - (int)b[i] - borrow;
        if (d < 0) {
            d += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = (uint8_t)d;
    }
}
#endif

/* Field primes p (big-endian) for all 8 Weierstrass curves. */
#if uECC_SUPPORTS_secp160r1
static const uint8_t P_SECP160R1[20] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0x7f,0xff,0xff,0xff
};
#endif
#if uECC_SUPPORTS_secp192r1
static const uint8_t P_SECP192R1[24] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
#endif
#if uECC_SUPPORTS_secp224r1
static const uint8_t P_SECP224R1[28] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01
};
#endif
#if uECC_SUPPORTS_secp256r1
static const uint8_t P_SECP256R1[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
#endif
#if uECC_SUPPORTS_secp256k1
static const uint8_t P_SECP256K1[32] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,0xff,0xff,0xfc,0x2f
};
#endif
#if uECC_SUPPORTS_secp384r1
static const uint8_t P_SECP384R1[48] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff
};
#endif
#if uECC_SUPPORTS_brainpoolP256r1
static const uint8_t P_BP256R1[32] = {
    0xa9,0xfb,0x57,0xdb,0xa1,0xee,0xa9,0xbc,0x3e,0x66,0x0a,0x90,0x9d,0x83,0x8d,0x72,
    0x6e,0x3b,0xf6,0x23,0xd5,0x26,0x20,0x28,0x20,0x13,0x48,0x1d,0x1f,0x6e,0x53,0x77
};
#endif
#if uECC_SUPPORTS_brainpoolP384r1
static const uint8_t P_BP384R1[48] = {
    0x8c,0xb9,0x1e,0x82,0xa3,0x38,0x6d,0x28,0x0f,0x5d,0x6f,0x7e,0x50,0xe6,0x41,0xdf,
    0x15,0x2f,0x71,0x09,0xed,0x54,0x56,0xb4,0x12,0xb1,0xda,0x19,0x7f,0xb7,0x11,0x23,
    0xac,0xd3,0xa7,0x29,0x90,0x1d,0x1a,0x71,0x87,0x47,0x00,0x13,0x31,0x07,0xec,0x53
};
#endif

#if uECC_SUPPORTS_secp224r1
static void test_secp224r1_mod_sqrt_edges(void) {
    uECC_Curve c = uECC_secp224r1();
    (void)c;
#if uECC_SUPPORT_COMPRESSED_POINT
    /* Exact valid secp224r1 points where y^2 = 1 (y = 1, p - 1) and y^2 = p - 1 (y = +/-sqrt(-1)).
       Both broke the legacy NSA Routine 3.2.8 mod_sqrt_secp224r1(). */
    static const uint8_t X_Y1[28] = {
        0x3b,0x58,0x89,0x35,0x2d,0xdf,0x74,0x68,0xbf,0x8c,0x07,0x29,0x21,0x2a,
        0xa1,0xb2,0xa3,0xfc,0xb1,0xa8,0x44,0xb8,0xbe,0x91,0xab,0xb7,0x53,0xd5
    };
    static const uint8_t Y_1[28] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
    };
    static const uint8_t X_YM1[28] = {
        0x79,0xa7,0x2a,0xab,0x03,0xcb,0xeb,0xdb,0xa7,0x80,0x37,0x2d,0x14,0xff,
        0xf0,0x42,0x65,0x37,0xb4,0x54,0xb8,0x55,0x77,0x9b,0x16,0x81,0x08,0x53
    };
    static const uint8_t Y_SQRT_M1[28] = {
        0xe0,0x4c,0xe3,0xd9,0xfc,0x37,0xfa,0x7c,0xfa,0xca,0x1a,0x05,0xaf,0x30,
        0x62,0xab,0x2c,0xb9,0x69,0xe6,0xc1,0x98,0xa5,0xe7,0x1b,0xda,0xbe,0x19
    };
    const uint8_t *xs[2] = { X_Y1, X_YM1 };
    const uint8_t *ys[2] = { Y_1, Y_SQRT_M1 };
    int idx, neg;
    for (idx = 0; idx < 2; ++idx) {
        for (neg = 0; neg < 2; ++neg) {
            uint8_t y_be[28], pub[56], comp[29], dec[56];
            if (neg) {
                sub_be(y_be, P_SECP224R1, ys[idx], 28);
            } else {
                memcpy(y_be, ys[idx], 28);
            }
            be_to_api(pub, xs[idx], 28);
            be_to_api(pub + 28, y_be, 28);
            CHECK(uECC_valid_public_key(pub, c) == 1, "secp224r1 edge point must be valid");
            uECC_compress(pub, comp, c);
            memset(dec, 0xCC, sizeof(dec));
            CHECK(uECC_decompress(comp, dec, c) == 1, "secp224r1 edge point decompress failed");
            CHECK(memcmp(pub, dec, 56) == 0, "secp224r1 edge point decompress mismatch");
        }
    }
#endif

#if uECC_ENABLE_VLI_API
    {
        wordcount_t nw = (wordcount_t)uECC_curve_num_words(c);
        const uECC_word_t *p = uECC_curve_p(c);
        uECC_word_t a[32], y[32], sq[32], pm1[32];
        unsigned iter;

        /* a = 0 -> sqrt(0) = 0 */
        uECC_vli_clear(a, nw);
        uECC_vli_mod_sqrt(a, c);
        CHECK(uECC_vli_isZero(a, nw) == 1, "mod_sqrt_secp224r1(0) != 0");

        /* a = 1 -> sqrt(1)^2 = 1 */
        uECC_vli_clear(a, nw);
        a[0] = 1;
        uECC_vli_set(y, a, nw);
        uECC_vli_mod_sqrt(y, c);
        uECC_vli_modSquare_fast(sq, y, c);
        CHECK(uECC_vli_equal(sq, a, nw) == 1, "mod_sqrt_secp224r1(1)^2 != 1");

        /* a = p - 1 -> sqrt(p - 1)^2 = p - 1 */
        uECC_vli_clear(a, nw);
        a[0] = 1;
        uECC_vli_sub(pm1, p, a, nw);
        uECC_vli_set(y, pm1, nw);
        uECC_vli_mod_sqrt(y, c);
        uECC_vli_modSquare_fast(sq, y, c);
        CHECK(uECC_vli_equal(sq, pm1, nw) == 1, "mod_sqrt_secp224r1(p-1)^2 != p-1");

        /* 64 random quadratic residues */
        for (iter = 0; iter < 64; ++iter) {
            uint8_t rb[28];
            det_rng(rb, 28);
            uECC_vli_bytesToNative(a, rb, 28);
            if (uECC_vli_cmp(p, a, nw) != 1) {
                uECC_vli_sub(a, a, p, nw);
            }
            uECC_vli_modSquare_fast(a, a, c);
            uECC_vli_set(y, a, nw);
            uECC_vli_mod_sqrt(y, c);
            uECC_vli_modSquare_fast(sq, y, c);
            CHECK(uECC_vli_equal(sq, a, nw) == 1, "mod_sqrt_secp224r1(r^2)^2 != r^2");
        }
    }
#endif
}
#endif

static void test_curve(const char *name, uECC_Curve c, const uint8_t *p_be) {
    unsigned num_bytes = (unsigned)uECC_curve_public_key_size(c) / 2u;
    unsigned pub_sz = num_bytes * 2u;
    unsigned priv_sz = (unsigned)uECC_curve_private_key_size(c);
    uint8_t priv1[48], pub1[96], priv2[48], pub2[96];
    uint8_t sec1[48], sec2[48];
    uint8_t bad_pub[96];
    uint8_t p_api[48], p_plus_1_be[48], one_be[48];
    uint8_t x0_be[48], x0_plus_p_be[48];
    int have_x0_plus_p = 0;
    unsigned attempt;

    (void)name;
    if (num_bytes < 20u || num_bytes > 48u || priv_sz > 48u) {
        CHECK(0, "unexpected curve size");
        return;
    }
    memset(one_be, 0, sizeof(one_be));
    one_be[num_bytes - 1u] = 1u;
    add_be(p_plus_1_be, p_be, one_be, num_bytes);
    be_to_api(p_api, p_be, num_bytes);

    CHECK(uECC_make_key(pub1, priv1, c) == 1, "make_key 1 failed");
    CHECK(uECC_make_key(pub2, priv2, c) == 1, "make_key 2 failed");
    CHECK(uECC_valid_public_key(pub1, c) == 1, "pub1 should be valid");
    CHECK(uECC_valid_public_key(pub2, c) == 1, "pub2 should be valid");

    /* Try to find a valid key with x0 + p < 2^(8*num_bytes) (guaranteed quickly on Brainpool). */
    for (attempt = 0; attempt < 32; ++attempt) {
        api_to_be(x0_be, pub1, num_bytes);
        if (add_be(x0_plus_p_be, x0_be, p_be, num_bytes) == 0) {
            have_x0_plus_p = 1;
            break;
        }
        if (attempt < 31) {
            uint8_t tmp_priv[48], tmp_pub[96];
            if (uECC_make_key(tmp_pub, tmp_priv, c)) {
                api_to_be(x0_be, tmp_pub, num_bytes);
                if (add_be(x0_plus_p_be, x0_be, p_be, num_bytes) == 0) {
                    memcpy(pub1, tmp_pub, pub_sz);
                    memcpy(priv1, tmp_priv, priv_sz);
                    have_x0_plus_p = 1;
                    break;
                }
            }
        }
    }

    /* --- 1. Valid shared_secret baseline --- */
    CHECK(uECC_shared_secret(pub2, priv1, sec1, c) == 1, "valid shared_secret 1 failed");
    CHECK(uECC_shared_secret(pub1, priv2, sec2, c) == 1, "valid shared_secret 2 failed");
    CHECK(memcmp(sec1, sec2, num_bytes) == 0, "ECDH mismatch");

    /* --- 2. uECC_shared_secret() must reject invalid public keys and wipe secret --- */
    /* 2a. Point at infinity (0, 0) */
    memset(bad_pub, 0, pub_sz);
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(bad_pub, priv1, sec1, c) == 0, "shared_secret accepted (0,0)");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on (0,0)");

    /* 2b. Off-curve point (flip bit 1 of y LSB) */
    memcpy(bad_pub, pub2, pub_sz);
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
    bad_pub[num_bytes] ^= 0x02u;
#else
    bad_pub[pub_sz - 1u] ^= 0x02u;
#endif
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(bad_pub, priv1, sec1, c) == 0, "shared_secret accepted off-curve key");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on off-curve key");

    /* 2c. (x, 0) */
    memcpy(bad_pub, pub2, num_bytes);
    memset(bad_pub + num_bytes, 0, num_bytes);
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(bad_pub, priv1, sec1, c) == 0, "shared_secret accepted (x,0)");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on (x,0)");

    /* 2d. x == p, y == p, x == 0xFF..FF, y == 0xFF..FF */
    memcpy(bad_pub, pub2, pub_sz);
    memcpy(bad_pub, p_api, num_bytes);
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(bad_pub, priv1, sec1, c) == 0, "shared_secret accepted x == p");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on x == p");

    memcpy(bad_pub, pub2, pub_sz);
    memcpy(bad_pub + num_bytes, p_api, num_bytes);
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(bad_pub, priv1, sec1, c) == 0, "shared_secret accepted y == p");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on y == p");

    memcpy(bad_pub, pub2, pub_sz);
    memset(bad_pub, 0xFF, num_bytes);
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(bad_pub, priv1, sec1, c) == 0, "shared_secret accepted x == FF..FF");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on x == FF..FF");

    /* 2e. Unreduced canonical-equivalent (x0 + p, y0) when representable */
    if (have_x0_plus_p) {
        memcpy(bad_pub, pub1, pub_sz);
        be_to_api(bad_pub, x0_plus_p_be, num_bytes);
        memset(sec1, 0xA5, num_bytes);
        CHECK(uECC_shared_secret(bad_pub, priv2, sec1, c) == 0, "shared_secret accepted (x0+p, y0)");
        CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on (x0+p, y0)");
    }

    /* 2f. Zero private key with valid public key -> fails and wipes secret */
    {
        uint8_t zero_priv[48];
        memset(zero_priv, 0, sizeof(zero_priv));
        memset(sec1, 0xA5, num_bytes);
        CHECK(uECC_shared_secret(pub2, zero_priv, sec1, c) == 0, "shared_secret accepted zero priv");
        CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on zero priv");
    }

    /* 2g. CT=0 RNG unset -> fails and wipes secret */
#if !uECC_CONSTANT_TIME
    uECC_set_rng(0);
    memset(sec1, 0xA5, num_bytes);
    CHECK(uECC_shared_secret(pub2, priv1, sec1, c) == 0, "shared_secret accepted unset RNG (CT=0)");
    CHECK(is_all_zero(sec1, num_bytes), "shared_secret did not wipe secret on unset RNG");
    uECC_set_rng(&det_rng);
#endif

    /* --- 3. uECC_verify() must reject invalid public keys --- */
#if uECC_SUPPORTS_ECDSA
    {
        uint8_t hash[48], sig[96];
        unsigned i;
        for (i = 0; i < num_bytes; ++i) {
            hash[i] = (uint8_t)(0x5Au ^ i);
        }
        CHECK(uECC_sign(priv1, hash, num_bytes, sig, c) == 1, "uECC_sign failed");
        CHECK(uECC_verify(pub1, hash, num_bytes, sig, c) == 1, "valid uECC_verify failed");

        /* Infinity (0,0) */
        memset(bad_pub, 0, pub_sz);
        CHECK(uECC_verify(bad_pub, hash, num_bytes, sig, c) == 0, "uECC_verify accepted (0,0)");

        /* Off-curve */
        memcpy(bad_pub, pub1, pub_sz);
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        bad_pub[num_bytes] ^= 0x02u;
#else
        bad_pub[pub_sz - 1u] ^= 0x02u;
#endif
        CHECK(uECC_verify(bad_pub, hash, num_bytes, sig, c) == 0, "uECC_verify accepted off-curve");

        /* (x, 0) */
        memcpy(bad_pub, pub1, num_bytes);
        memset(bad_pub + num_bytes, 0, num_bytes);
        CHECK(uECC_verify(bad_pub, hash, num_bytes, sig, c) == 0, "uECC_verify accepted (x,0)");

        /* x == p, y == p, x == FF..FF */
        memcpy(bad_pub, pub1, pub_sz);
        memcpy(bad_pub, p_api, num_bytes);
        CHECK(uECC_verify(bad_pub, hash, num_bytes, sig, c) == 0, "uECC_verify accepted x == p");

        memcpy(bad_pub, pub1, pub_sz);
        memcpy(bad_pub + num_bytes, p_api, num_bytes);
        CHECK(uECC_verify(bad_pub, hash, num_bytes, sig, c) == 0, "uECC_verify accepted y == p");

        /* Unreduced (x0 + p, y0) with real signature for (x0, y0)! */
        if (have_x0_plus_p) {
            memcpy(bad_pub, pub1, pub_sz);
            be_to_api(bad_pub, x0_plus_p_be, num_bytes);
            CHECK(uECC_verify(bad_pub, hash, num_bytes, sig, c) == 0,
                  "uECC_verify accepted unreduced (x0+p, y0)");
        }
    }
#endif

    /* --- 4. uECC_decompress() checks --- */
#if uECC_SUPPORT_COMPRESSED_POINT
    {
        uint8_t comp[49], dec[96], dec_odd[96];
        static const uint8_t bad_prefixes[] = { 0x00, 0x01, 0x04, 0x05, 0x7E, 0x7F, 0xFE, 0xFF };
        unsigned pi, x;
        int valid_cnt = 0, invalid_cnt = 0;

        /* 4a. Valid round-trip */
        uECC_compress(pub1, comp, c);
        memset(dec, 0xAA, pub_sz);
        CHECK(uECC_decompress(comp, dec, c) == 1, "valid decompress failed");
        CHECK(memcmp(pub1, dec, pub_sz) == 0, "valid decompress mismatch");

        /* 4b. Invalid prefix bytes must fail and wipe public_key */
        for (pi = 0; pi < sizeof(bad_prefixes); ++pi) {
            comp[0] = bad_prefixes[pi];
            memset(dec, 0xAA, pub_sz);
            CHECK(uECC_decompress(comp, dec, c) == 0, "decompress accepted invalid prefix");
            CHECK(is_all_zero(dec, pub_sz), "decompress did not wipe public_key on bad prefix");
        }

        /* 4c. Out-of-range x >= p: x = p, p + 1, 0xFF..FF, x0 + p */
        for (pi = 0; pi < 2; ++pi) {
            uint8_t pfx = (uint8_t)(0x02u + pi);

            comp[0] = pfx;
            memcpy(comp + 1, p_api, num_bytes);
            memset(dec, 0xAA, pub_sz);
            CHECK(uECC_decompress(comp, dec, c) == 0, "decompress accepted x == p");
            CHECK(is_all_zero(dec, pub_sz), "decompress did not wipe on x == p");

            comp[0] = pfx;
            be_to_api(comp + 1, p_plus_1_be, num_bytes);
            memset(dec, 0xAA, pub_sz);
            CHECK(uECC_decompress(comp, dec, c) == 0, "decompress accepted x == p + 1");
            CHECK(is_all_zero(dec, pub_sz), "decompress did not wipe on x == p + 1");

            comp[0] = pfx;
            memset(comp + 1, 0xFF, num_bytes);
            memset(dec, 0xAA, pub_sz);
            CHECK(uECC_decompress(comp, dec, c) == 0, "decompress accepted x == FF..FF");
            CHECK(is_all_zero(dec, pub_sz), "decompress did not wipe on x == FF..FF");

            if (have_x0_plus_p) {
                comp[0] = pfx;
                be_to_api(comp + 1, x0_plus_p_be, num_bytes);
                memset(dec, 0xAA, pub_sz);
                CHECK(uECC_decompress(comp, dec, c) == 0, "decompress accepted x == x0 + p");
                CHECK(is_all_zero(dec, pub_sz), "decompress did not wipe on x == x0 + p");
            }
        }

        /* 4d. Scan x = 1..64: verify residues decompress to valid points and non-residues fail + wipe */
        for (x = 1; x <= 64; ++x) {
            uint8_t x_be[48];
            int r2, r3;
            memset(x_be, 0, num_bytes);
            x_be[num_bytes - 1u] = (uint8_t)x;
            be_to_api(comp + 1, x_be, num_bytes);

            comp[0] = 0x02u;
            memset(dec, 0xAA, pub_sz);
            r2 = uECC_decompress(comp, dec, c);

            comp[0] = 0x03u;
            memset(dec_odd, 0xAA, pub_sz);
            r3 = uECC_decompress(comp, dec_odd, c);

            CHECK(r2 == r3, "decompress 0x02 and 0x03 validity disagreed");
            if (r2) {
                valid_cnt++;
                CHECK(uECC_valid_public_key(dec, c) == 1, "decompressed 0x02 point invalid");
                CHECK(uECC_valid_public_key(dec_odd, c) == 1, "decompressed 0x03 point invalid");
                CHECK(memcmp(dec, dec_odd, num_bytes) == 0, "0x02/0x03 x mismatch");
                CHECK(memcmp(dec + num_bytes, dec_odd + num_bytes, num_bytes) != 0,
                      "0x02/0x03 y must differ");
            } else {
                invalid_cnt++;
                CHECK(is_all_zero(dec, pub_sz), "decompress 0x02 did not wipe on non-residue");
                CHECK(is_all_zero(dec_odd, pub_sz), "decompress 0x03 did not wipe on non-residue");
            }
        }
        CHECK(valid_cnt >= 10 && invalid_cnt >= 10, "expected mix of residues and non-residues");
    }
#endif
}

int main(void) {
    uECC_set_rng(&det_rng);

#if uECC_SUPPORTS_secp160r1
    test_curve("secp160r1", uECC_secp160r1(), P_SECP160R1);
#endif
#if uECC_SUPPORTS_secp192r1
    test_curve("secp192r1", uECC_secp192r1(), P_SECP192R1);
#endif
#if uECC_SUPPORTS_secp224r1
    test_secp224r1_mod_sqrt_edges();
    test_curve("secp224r1", uECC_secp224r1(), P_SECP224R1);
#endif
#if uECC_SUPPORTS_secp256r1
    test_curve("secp256r1", uECC_secp256r1(), P_SECP256R1);
#endif
#if uECC_SUPPORTS_secp256k1
    test_curve("secp256k1", uECC_secp256k1(), P_SECP256K1);
#endif
#if uECC_SUPPORTS_secp384r1
    test_curve("secp384r1", uECC_secp384r1(), P_SECP384R1);
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    test_curve("brainpoolP256r1", uECC_brainpoolP256r1(), P_BP256R1);
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    test_curve("brainpoolP384r1", uECC_brainpoolP384r1(), P_BP384R1);
#endif

    if (g_failures) {
        fprintf(stderr, "test_pubkey_validation: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_pubkey_validation: ALL PASSED\n");
    return 0;
}
