/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* White-box regression tests for ECDSA r = x_R mod n reduction and post-reduction
   r == 0 rejection in uECC_sign_with_k_internal() across all Weierstrass curves,
   under both uECC_SUPPORT_RECOVER_PUBKEY=0 (default) and =1.

   Because every supported curve has prime order n, any non-infinity curve point
   G' is a valid generator of the exact same cyclic group of order n. By copying
   struct uECC_Curve_t with G' = k^-1 * Q_target for a target point Q_target
   (using k = 3 to avoid Co-Z ladder's documented {1, n-2, n-1} edge scalars,
   and k = k1 for RFC 6979 deterministic signing), we deterministically exercise:
     1. x_R in (n, p): r = x_R - n reduction for all 7 curves with p > n,
        both y parities, via uECC_sign_with_k() and uECC_sign_deterministic(),
        verifying r == d, 3*s == e + d*priv (mod n), uECC_verify() acceptance,
        and (when uECC_SUPPORT_RECOVER_PUBKEY=1) recovery_id in {2, 3} and
        uECC_recover_public_key() round-trip.
     2. x_R == n: post-reduction r == 0 rejection for all 3 curves where x == n
        is a quadratic residue (secp192r1, secp256k1, secp384r1),
        verifying uECC_sign_with_k() returns 0 and uECC_sign_deterministic()
        rejects attempt 0 (k1) and advances to attempt 1 (k2).
     3. secp160r1 (n > p): x_R = p - d (whose low 160 bits exceed n's low 160
        bits) is NOT spuriously reduced modulo n.
     4. x_R == 0 (when b is a quadratic residue): rejected with return 0.

   Compile standalone (this file #includes "uECC.c"):
     cc -O2 -I. test/test_sign_r_mod_n.c -o test_sign_r_mod_n && ./test_sign_r_mod_n
*/

/* Enable all 8 Weierstrass curves and built-in SHA-256 by default so every
   p > n curve and RFC 6979 path is covered and Montgomery curves use curve->mont_G. */
#ifndef uECC_SUPPORTS_secp160r1
#define uECC_SUPPORTS_secp160r1 1
#endif
#ifndef uECC_SUPPORTS_secp192r1
#define uECC_SUPPORTS_secp192r1 1
#endif
#ifndef uECC_SUPPORTS_secp224r1
#define uECC_SUPPORTS_secp224r1 1
#endif
#ifndef uECC_SUPPORTS_secp256r1
#define uECC_SUPPORTS_secp256r1 1
#endif
#ifndef uECC_SUPPORTS_secp256k1
#define uECC_SUPPORTS_secp256k1 1
#endif
#ifndef uECC_SUPPORTS_secp384r1
#define uECC_SUPPORTS_secp384r1 1
#endif
#ifndef uECC_SUPPORTS_brainpoolP256r1
#define uECC_SUPPORTS_brainpoolP256r1 1
#endif
#ifndef uECC_SUPPORTS_brainpoolP384r1
#define uECC_SUPPORTS_brainpoolP384r1 1
#endif
#ifndef uECC_SUPPORTS_SHA256
#define uECC_SUPPORTS_SHA256 1
#endif
/* Custom generators require runtime G loading rather than hardcoded comb/verify tables. */
#ifndef uECC_FIXED_BASE_COMB
#define uECC_FIXED_BASE_COMB 0
#endif
#ifndef uECC_VERIFY_METHOD
#define uECC_VERIFY_METHOD 0
#endif

#include "uECC.c"

#include <stdio.h>
#include <string.h>

#if uECC_HAS_WEIERSTRASS && uECC_HAS_ECDSA && !uECC_SINGLE_CURVE
#if uECC_FIXED_BASE_COMB || (uECC_VERIFY_METHOD == 3)
#error "test_sign_r_mod_n.c requires uECC_FIXED_BASE_COMB=0 and uECC_VERIFY_METHOD!=3"
#endif

static uint32_t g_test_prng = 0x2468ACE1UL;
static int test_det_rng(uint8_t *dest, unsigned size) {
    while (size--) {
        g_test_prng ^= g_test_prng << 13;
        g_test_prng ^= g_test_prng >> 17;
        g_test_prng ^= g_test_prng << 5;
        *dest++ = (uint8_t)g_test_prng;
    }
    return 1;
}

#if (uECC_PLATFORM == uECC_pic18)
/* On PIC18, uECC_secp*() returns a Flash pointer (or packed uECC_Curve_rom_t) that
   uECC_LOAD_CURVE() unpacks into g_curve_ram; passing any pointer != &g_curve_ram to
   public uECC_* APIs triggers load_curve() as if it were a ROM descriptor. Stage
   RAM-synthesized custom curves into g_curve_ram and keep large curve structs static
   to stay within XC8's 256-byte auto-variable bank limit. */
#define TEST_CURVE_STORAGE static
static uECC_Curve test_use_custom_curve(const struct uECC_Curve_t *c) {
    memcpy(&g_curve_ram, c, sizeof(g_curve_ram));
    g_curve_loaded = 0;
    return &g_curve_ram;
}
#else
#define TEST_CURVE_STORAGE
#define test_use_custom_curve(c) (c)
#endif

/* Populate a mutable copy of base with generator G' = (Gx, Gy). */
static void make_custom_curve(struct uECC_Curve_t *dst,
                              uECC_word_t *mont_G_buf,
                              uECC_Curve base,
                              const uECC_word_t *Gx,
                              const uECC_word_t *Gy) {
    wordcount_t nw = base->num_words;
    memcpy(dst, base, sizeof(*dst));
#if uECC_PACK_CURVE_PARAMS && (uECC_PLATFORM != uECC_pic18)
    {
        uECC_word_t *G_dst = mont_G_buf + 2 * uECC_MAX_WORDS;
        uECC_vli_clear(G_dst, (wordcount_t)(2 * uECC_MAX_WORDS));
        uECC_vli_set(G_dst, Gx, nw);
        uECC_vli_set(G_dst + nw, Gy, nw);
        dst->G = G_dst;
    }
#else
    uECC_vli_clear(dst->G, (wordcount_t)(2 * uECC_MAX_WORDS));
    uECC_vli_set(dst->G, Gx, nw);
    uECC_vli_set(dst->G + nw, Gy, nw);
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    if (dst->mont_one != 0) {
        uECC_vli_set(mont_G_buf, dst->G, (wordcount_t)(2 * nw));
        vli_field_point_to_mont(mont_G_buf, dst);
        dst->mont_G = mont_G_buf;
    }
#else
    (void)mont_G_buf;
#endif
}

/* Attempt to lift x into an on-curve point (x, y) with requested y parity (0 or 1).
   Returns 1 if x^3 + ax + b is a nonzero quadratic residue mod p, else 0. */
static int lift_x_on_curve(uECC_word_t *y_out,
                           const uECC_word_t *x,
                           uint8_t parity,
                           uECC_Curve curve) {
    uECC_word_t pt[uECC_MAX_WORDS * 2];
    wordcount_t nw = curve->num_words;

    if (uECC_vli_cmp_unsafe(curve->p, x, nw) != 1) {
        return 0;
    }
    uECC_vli_set(pt, x, nw);
    CURVE_X_SIDE(pt + nw, pt, curve);
    curve_mod_sqrt(pt + nw, curve);
    if (uECC_vli_isZero(pt + nw, nw) || !VALID_POINT_LOADED(pt, curve)) {
        return 0;
    }
    if ((uint8_t)(pt[nw] & 1u) != (parity & 1u)) {
        uECC_vli_sub(pt + nw, curve->p, pt + nw, nw);
        if (!VALID_POINT_LOADED(pt, curve)) {
            return 0;
        }
    }
    uECC_vli_set(y_out, pt + nw, nw);
    return 1;
}

#if uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256
/* Compute the first two valid RFC 6979 candidate nonces k1, k2 in [1, n - 1]
   for (private_key, message_hash) using built-in SHA-256. */
static void test_update_V(const uECC_HashContext *hash_context, uint8_t *K, uint8_t *V) {
    HMAC_init(hash_context, K);
    HMAC_update(hash_context, V, hash_context->result_size);
    HMAC_finish(hash_context, K, V);
}

static int compute_rfc6979_k1_k2(uECC_word_t *k1_out,
                                 uECC_word_t *k2_out,
                                 const uint8_t *private_key,
                                 const uint8_t *message_hash,
                                 unsigned hash_size,
                                 uECC_Curve curve) {
    uECC_SHA256_HashContext hc;
    uint8_t *K, *V;
    unsigned num_n_bytes = (unsigned)BITS_TO_BYTES(curve->num_n_bits);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    uint8_t octets[uECC_MAX_WORDS * uECC_WORD_SIZE];
    unsigned i, found = 0;
    unsigned tries;

    uECC_SHA256_HashContext_init(&hc);
    K = hc.uECC.tmp;
    V = K + hc.uECC.result_size;

    rfc6979_bits2octets(octets, message_hash, hash_size, curve);
    for (i = 0; i < hc.uECC.result_size; ++i) {
        V[i] = 0x01;
        K[i] = 0;
    }

    HMAC_init(&hc.uECC, K);
    V[hc.uECC.result_size] = 0x00;
    HMAC_update(&hc.uECC, V, hc.uECC.result_size + 1);
    HMAC_update(&hc.uECC, private_key, num_n_bytes);
    HMAC_update(&hc.uECC, octets, num_n_bytes);
    HMAC_finish(&hc.uECC, K, K);
    test_update_V(&hc.uECC, K, V);

    HMAC_init(&hc.uECC, K);
    V[hc.uECC.result_size] = 0x01;
    HMAC_update(&hc.uECC, V, hc.uECC.result_size + 1);
    HMAC_update(&hc.uECC, private_key, num_n_bytes);
    HMAC_update(&hc.uECC, octets, num_n_bytes);
    HMAC_finish(&hc.uECC, K, K);
    test_update_V(&hc.uECC, K, V);

    for (tries = 0; tries < 64u && found < 2u; ++tries) {
        uECC_word_t T[uECC_MAX_WORDS];
        unsigned t_len = 0;
        while (t_len < num_n_bytes) {
            test_update_V(&hc.uECC, K, V);
            for (i = 0; i < hc.uECC.result_size && t_len < num_n_bytes; ++i) {
                octets[t_len++] = V[i];
            }
        }
        rfc6979_bits2int_be(T, octets, num_n_bytes, curve);
        if (!uECC_vli_isZero(T, num_n_words) && uECC_vli_cmp(curve->n, T, num_n_words) == 1) {
            if (found == 0u) {
                uECC_vli_set(k1_out, T, num_n_words);
            } else {
                uECC_vli_set(k2_out, T, num_n_words);
            }
            ++found;
        }
        HMAC_init(&hc.uECC, K);
        V[hc.uECC.result_size] = 0x00;
        HMAC_update(&hc.uECC, V, hc.uECC.result_size + 1);
        HMAC_finish(&hc.uECC, K, K);
        test_update_V(&hc.uECC, K, V);
    }
    return found == 2u;
}

#endif /* uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256 */

/* Verify k_small * s == (e + d * priv) mod n independently of signing arithmetic. */
static int verify_s_equation(const uECC_word_t *s_got,
                             unsigned k_small,
                             unsigned d,
                             const uint8_t *priv_bytes,
                             const uint8_t *hash,
                             unsigned hash_size,
                             uECC_Curve curve) {
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    uECC_word_t priv_w[uECC_MAX_WORDS], rhs[uECC_MAX_WORDS], lhs[uECC_MAX_WORDS];
    unsigned i;

    uECC_vli_clear(priv_w, nnw);
    uECC_vli_bytesToNative(priv_w, priv_bytes, BITS_TO_BYTES(curve->num_n_bits));
    bits2int(rhs, hash, hash_size, curve);
    for (i = 0; i < d; ++i) {
        uECC_vli_modAdd(rhs, rhs, priv_w, curve->n, nnw);
    }
    uECC_vli_clear(lhs, nnw);
    for (i = 0; i < k_small; ++i) {
        uECC_vli_modAdd(lhs, lhs, s_got, curve->n, nnw);
    }
    return uECC_vli_equal(lhs, rhs, nnw) != 0;
}

/* Build a custom curve whose generator G' satisfies k_val * G' == (target_x, target_y). */
static int make_curve_for_target(struct uECC_Curve_t *out_curve,
                                 uECC_word_t *mont_G_out,
                                 uECC_Curve base,
                                 const uECC_word_t *target_x,
                                 const uECC_word_t *target_y,
                                 const uECC_word_t *k_inv) {
    TEST_CURVE_STORAGE struct uECC_Curve_t tmp_curve;
    uECC_word_t tmp_mont_G[uECC_MAX_WORDS * 4];
    uECC_word_t g_prime[uECC_MAX_WORDS * 2];
    uECC_word_t tmp1[uECC_MAX_WORDS], tmp2[uECC_MAX_WORDS];
    wordcount_t nw = base->num_words;

    make_custom_curve(&tmp_curve, tmp_mont_G, base, target_x, target_y);
    if (!EccPoint_mult_G(g_prime, k_inv, tmp1, tmp2, test_use_custom_curve(&tmp_curve)) ||
        !VALID_POINT_LOADED(g_prime, base)) {
        return 0;
    }
    make_custom_curve(out_curve, mont_G_out, base, g_prime, g_prime + nw);
    return 1;
}

uECC_MAYBE_UNUSED
static int test_curve_r_mod_n(const char *name, uECC_Curve base, int expect_x_eq_n_qr) {
#if (uECC_PLATFORM == uECC_pic18)
    static struct uECC_Curve_t base_ram;
#endif
    wordcount_t nw;
    wordcount_t nnw;
    unsigned comp_sz;
    unsigned priv_sz;
    unsigned pub_sz;

    uECC_word_t priv_buf[uECC_MAX_WORDS];
#if uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256
    uECC_word_t k1_bytes_buf[uECC_MAX_WORDS];
    uECC_word_t k2_bytes_buf[uECC_MAX_WORDS];
    uint8_t *k1_bytes = (uint8_t *)k1_bytes_buf;
    uint8_t *k2_bytes = (uint8_t *)k2_bytes_buf;
#endif
    uECC_word_t k3_bytes_buf[uECC_MAX_WORDS];
    uECC_word_t pub_buf[uECC_MAX_WORDS * 2];
    uECC_word_t rec_buf[uECC_MAX_WORDS * 2];
    uECC_word_t sig_buf[uECC_MAX_WORDS * 2];
    uECC_word_t sig2_buf[uECC_MAX_WORDS * 2];
    uint8_t *priv_bytes = (uint8_t *)priv_buf;
    uint8_t *k3_bytes = (uint8_t *)k3_bytes_buf;
    uint8_t *pub = (uint8_t *)pub_buf;
    uint8_t *rec = (uint8_t *)rec_buf;
    uint8_t *sig = (uint8_t *)sig_buf;
    uint8_t *sig2 = (uint8_t *)sig2_buf;
    uint8_t hash[48];

    uECC_word_t priv_w[uECC_MAX_WORDS];
    uECC_word_t k3_w[uECC_MAX_WORDS], k3_inv[uECC_MAX_WORDS];
#if uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256
    uECC_word_t k1_w[uECC_MAX_WORDS], k2_w[uECC_MAX_WORDS], k1_inv[uECC_MAX_WORDS];
    uECC_word_t mont_G_det_buf[uECC_MAX_WORDS * 4];
    TEST_CURVE_STORAGE struct uECC_Curve_t custom_det;
    uECC_SHA256_HashContext hc;
#endif
    uECC_word_t x_cand[uECC_MAX_WORDS], y_cand[uECC_MAX_WORDS];
    uECC_word_t r_got[uECC_MAX_WORDS], s_got[uECC_MAX_WORDS];
    uECC_word_t d_w[uECC_MAX_WORDS];
    uECC_word_t mont_G_buf[uECC_MAX_WORDS * 4];
    TEST_CURVE_STORAGE struct uECC_Curve_t custom;
    unsigned i;

    (void)rec;
    (void)sig2;

#if (uECC_PLATFORM == uECC_pic18)
    memcpy(&base_ram, uECC_LOAD_CURVE(base), sizeof(base_ram));
    base = &base_ram;
#endif
    nw = base->num_words;
    nnw = (wordcount_t)BITS_TO_WORDS(base->num_n_bits);
    comp_sz = (unsigned)base->num_bytes;
    priv_sz = (unsigned)BITS_TO_BYTES(base->num_n_bits);
    pub_sz = 2u * comp_sz;

    /* Fixed non-trivial private key and deterministic hash. */
    uECC_vli_clear(priv_w, nnw);
    priv_w[0] = 0x57u;
    if (nnw > 1) {
        priv_w[1] = 0x13u;
    }
    uECC_vli_nativeToBytes(priv_bytes, (int)priv_sz, priv_w);

    /* Use k = 3 (avoids Co-Z ladder's documented {1, n-2, n-1} scalars). */
    uECC_vli_clear(k3_w, nnw);
    k3_w[0] = 3;
    uECC_vli_nativeToBytes(k3_bytes, (int)priv_sz, k3_w);
    uECC_vli_modInv(k3_inv, k3_w, base->n, nnw);

    for (i = 0; i < sizeof(hash); ++i) {
        hash[i] = (uint8_t)(0x3Cu ^ (i * 7u));
    }

#if uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256
    if (!compute_rfc6979_k1_k2(k1_w, k2_w, priv_bytes, hash, comp_sz, base)) {
        printf("FAIL %s: compute_rfc6979_k1_k2 failed\n", name);
        return 0;
    }
    uECC_vli_nativeToBytes(k1_bytes, (int)priv_sz, k1_w);
    uECC_vli_nativeToBytes(k2_bytes, (int)priv_sz, k2_w);
    uECC_vli_modInv(k1_inv, k1_w, base->n, nnw);
#endif

    if (base->num_n_bits > (bitcount_t)base->num_bytes * 8) {
        /* secp160r1: p < n. Pick x_R = p - d (whose low 160 bits >> n's low 160 bits)
           and verify signing does NOT spuriously subtract n. */
        unsigned d;
        int found = 0;
        for (d = 1u; d <= 64u; ++d) {
            uECC_vli_clear(d_w, nw);
            d_w[0] = (uECC_word_t)d;
            uECC_vli_sub(x_cand, base->p, d_w, nw);
            if (lift_x_on_curve(y_cand, x_cand, 0, base)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            printf("FAIL %s: no on-curve point near p\n", name);
            return 0;
        }
        if (!make_curve_for_target(&custom, mont_G_buf, base, x_cand, y_cand, k3_inv)) {
            printf("FAIL %s: make_curve_for_target failed for near-p\n", name);
            return 0;
        }
        if (!uECC_compute_public_key(priv_bytes, pub, test_use_custom_curve(&custom)) ||
            !uECC_valid_public_key(pub, test_use_custom_curve(&custom))) {
            printf("FAIL %s: compute_public_key failed for near-p G'\n", name);
            return 0;
        }
        if (!uECC_sign_with_k(priv_bytes, hash, comp_sz, k3_bytes, sig, test_use_custom_curve(&custom))) {
            printf("FAIL %s: sign_with_k(k=3) failed for near-p G'\n", name);
            return 0;
        }
        uECC_vli_clear(r_got, nnw);
        uECC_vli_bytesToNative(r_got, sig, (int)comp_sz);
        if (!uECC_vli_equal(r_got, x_cand, nw)) {
            printf("FAIL %s: near-p x_R was unexpectedly modified\n", name);
            return 0;
        }
        if (!uECC_verify(pub, hash, comp_sz, sig, test_use_custom_curve(&custom))) {
            printf("FAIL %s: verify failed for near-p G'\n", name);
            return 0;
        }
    } else {
        /* Curves with p > n: test x_R = n + d (both y parities) -> r == d. */
        unsigned d;
        int found = 0;
        for (d = 1u; d <= 64u; ++d) {
            uECC_vli_clear(d_w, nw);
            d_w[0] = (uECC_word_t)d;
            if (uECC_vli_add(x_cand, base->n, d_w, nw)) {
                break;
            }
            if (lift_x_on_curve(y_cand, x_cand, 0, base)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            printf("FAIL %s: no on-curve x_R = n + d in 1..64\n", name);
            return 0;
        }

        for (i = 0; i < 2u; ++i) {
            uint8_t parity = (uint8_t)i;
            if (!lift_x_on_curve(y_cand, x_cand, parity, base)) {
                printf("FAIL %s: lift_x_on_curve parity=%u failed\n", name, (unsigned)parity);
                return 0;
            }
            if (!make_curve_for_target(&custom, mont_G_buf, base, x_cand, y_cand, k3_inv)) {
                printf("FAIL %s: make_curve_for_target failed for x_R=n+%u\n", name, d);
                return 0;
            }
            if (!uECC_compute_public_key(priv_bytes, pub, test_use_custom_curve(&custom)) ||
                !uECC_valid_public_key(pub, test_use_custom_curve(&custom))) {
                printf("FAIL %s: compute_public_key failed for x_R=n+%u\n", name, d);
                return 0;
            }

            /* 1a. uECC_sign_with_k(k = 3) => R = 3 * G' = (n + d, y), must emit r == d. */
            memset(sig, 0xCC, pub_sz);
            if (!uECC_sign_with_k(priv_bytes, hash, comp_sz, k3_bytes, sig, test_use_custom_curve(&custom))) {
                printf("FAIL %s: sign_with_k(k=3) returned 0 for x_R=n+%u\n", name, d);
                return 0;
            }
            uECC_vli_clear(r_got, nnw);
            uECC_vli_clear(s_got, nnw);
            uECC_vli_bytesToNative(r_got, sig, (int)comp_sz);
            uECC_vli_bytesToNative(s_got, sig + comp_sz, (int)comp_sz);
            if (!uECC_vli_equal(r_got, d_w, nw)) {
                printf("FAIL %s: sign_with_k(k=3) did not reduce r = x_R - n (parity=%u)\n",
                       name, (unsigned)parity);
                return 0;
            }
            if (!verify_s_equation(s_got, 3u, d, priv_bytes, hash, comp_sz, base)) {
                printf("FAIL %s: sign_with_k(k=3) s mismatch after r reduction\n", name);
                return 0;
            }
            if (!uECC_verify(pub, hash, comp_sz, sig, test_use_custom_curve(&custom))) {
                printf("FAIL %s: uECC_verify rejected reduced-r signature (k=3)\n", name);
                return 0;
            }
            hash[0] ^= 1u;
            if (uECC_verify(pub, hash, comp_sz, sig, test_use_custom_curve(&custom))) {
                printf("FAIL %s: uECC_verify accepted tampered hash\n", name);
                return 0;
            }
            hash[0] ^= 1u;

#if uECC_SUPPORT_RECOVER_PUBKEY
            {
                uECC_word_t k_copy[uECC_MAX_WORDS];
                uint8_t recid = 0xFF;
                uECC_vli_set(k_copy, k3_w, nnw);
                if (!uECC_sign_with_k_internal(priv_bytes, hash, comp_sz, k_copy,
                                               sig2, &recid, test_use_custom_curve(&custom))) {
                    printf("FAIL %s: sign_with_k_internal recoverable failed\n", name);
                    return 0;
                }
                if (memcmp(sig, sig2, pub_sz) != 0) {
                    printf("FAIL %s: recoverable vs non-recoverable sig mismatch\n", name);
                    return 0;
                }
                if (recid != (uint8_t)(2u | parity)) {
                    printf("FAIL %s: expected recid=%u, got %u\n",
                           name, (unsigned)(2u | parity), (unsigned)recid);
                    return 0;
                }
                if (!uECC_recover_public_key(hash, comp_sz, sig2, recid, rec, test_use_custom_curve(&custom)) ||
                    memcmp(rec, pub, pub_sz) != 0) {
                    printf("FAIL %s: recover_public_key mismatch for x_R=n+%u\n", name, d);
                    return 0;
                }
            }
#endif

#if uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256
            /* 1b. Full RFC 6979 uECC_sign_deterministic with G_det = k1^-1 * (n + d, y):
               attempt 0 computes k1 * G_det = (n + d, y), must emit r == d. */
            if (!make_curve_for_target(&custom_det, mont_G_det_buf, base, x_cand, y_cand, k1_inv)) {
                printf("FAIL %s: make_curve_for_target(k1_inv) failed\n", name);
                return 0;
            }
            if (!uECC_compute_public_key(priv_bytes, pub, test_use_custom_curve(&custom_det))) {
                printf("FAIL %s: compute_public_key failed for G_det\n", name);
                return 0;
            }
            uECC_SHA256_HashContext_init(&hc);
            if (!uECC_sign_deterministic(priv_bytes, hash, comp_sz, &hc.uECC, sig, test_use_custom_curve(&custom_det))) {
                printf("FAIL %s: sign_deterministic failed for x_R=n+%u\n", name, d);
                return 0;
            }
            uECC_vli_clear(r_got, nnw);
            uECC_vli_bytesToNative(r_got, sig, (int)comp_sz);
            if (!uECC_vli_equal(r_got, d_w, nw)) {
                printf("FAIL %s: sign_deterministic did not reduce r = x_R - n\n", name);
                return 0;
            }
            if (!uECC_sign_with_k(priv_bytes, hash, comp_sz, k1_bytes, sig2, test_use_custom_curve(&custom_det)) ||
                memcmp(sig, sig2, pub_sz) != 0) {
                printf("FAIL %s: sign_deterministic != sign_with_k(k1)\n", name);
                return 0;
            }
            if (!uECC_verify(pub, hash, comp_sz, sig, test_use_custom_curve(&custom_det))) {
                printf("FAIL %s: verify failed on sign_deterministic reduced-r sig\n", name);
                return 0;
            }
#if uECC_SUPPORT_RECOVER_PUBKEY
            {
                uint8_t recid = 0xFF;
                uECC_SHA256_HashContext_init(&hc);
                if (!uECC_sign_deterministic_recoverable(priv_bytes, hash, comp_sz,
                                                         &hc.uECC, sig2, &recid, test_use_custom_curve(&custom_det)) ||
                    memcmp(sig, sig2, pub_sz) != 0 ||
                    recid != (uint8_t)(2u | parity)) {
                    printf("FAIL %s: sign_deterministic_recoverable mismatch\n", name);
                    return 0;
                }
                if (!uECC_recover_public_key(hash, comp_sz, sig2, recid, rec, test_use_custom_curve(&custom_det)) ||
                    memcmp(rec, pub, pub_sz) != 0) {
                    printf("FAIL %s: deterministic recover_public_key mismatch\n", name);
                    return 0;
                }
            }
#endif
#endif /* uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256 */
        }

        /* 2. x_R == n => post-reduction r == 0 MUST be rejected! */
        if (expect_x_eq_n_qr) {
            if (!lift_x_on_curve(y_cand, base->n, 0, base)) {
                printf("FAIL %s: expected x == n to be on curve\n", name);
                return 0;
            }
            if (!make_curve_for_target(&custom, mont_G_buf, base, base->n, y_cand, k3_inv)) {
                printf("FAIL %s: make_curve_for_target failed for x == n\n", name);
                return 0;
            }

            /* 2a. uECC_sign_with_k(k = 3) must return 0 (r = n mod n == 0). */
            if (uECC_sign_with_k(priv_bytes, hash, comp_sz, k3_bytes, sig, test_use_custom_curve(&custom)) != 0) {
                printf("FAIL %s: sign_with_k accepted x_R == n (r == 0 mod n)\n", name);
                return 0;
            }

#if uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256
            /* 2b. uECC_sign_deterministic with G_det = k1^-1 * (n, y):
               attempt 0 hits x_R == n -> rejected; must advance to attempt 1 (k2)! */
            if (!make_curve_for_target(&custom_det, mont_G_det_buf, base, base->n, y_cand, k1_inv)) {
                printf("FAIL %s: make_curve_for_target(k1_inv) failed for x == n\n", name);
                return 0;
            }
            if (!uECC_compute_public_key(priv_bytes, pub, test_use_custom_curve(&custom_det))) {
                printf("FAIL %s: compute_public_key failed for x==n G_det\n", name);
                return 0;
            }
            uECC_SHA256_HashContext_init(&hc);
            if (!uECC_sign_deterministic(priv_bytes, hash, comp_sz, &hc.uECC, sig, test_use_custom_curve(&custom_det))) {
                printf("FAIL %s: sign_deterministic failed to retry past x_R == n\n", name);
                return 0;
            }
            if (!uECC_sign_with_k(priv_bytes, hash, comp_sz, k2_bytes, sig2, test_use_custom_curve(&custom_det)) ||
                memcmp(sig, sig2, pub_sz) != 0) {
                printf("FAIL %s: sign_deterministic did not advance to k2 after x_R == n\n", name);
                return 0;
            }
            if (!uECC_verify(pub, hash, comp_sz, sig, test_use_custom_curve(&custom_det))) {
                printf("FAIL %s: verify failed after x_R == n retry\n", name);
                return 0;
            }
#endif /* uECC_RFC6979_CONFORMANT && uECC_SUPPORTS_SHA256 */
        }
    }

    /* 3. x_R == 0 (when b is a quadratic residue): must be rejected with return 0. */
    uECC_vli_clear(x_cand, nw);
    if (lift_x_on_curve(y_cand, x_cand, 0, base)) {
        if (!make_curve_for_target(&custom, mont_G_buf, base, x_cand, y_cand, k3_inv)) {
            printf("FAIL %s: make_curve_for_target failed for x == 0\n", name);
            return 0;
        }
        if (uECC_sign_with_k(priv_bytes, hash, comp_sz, k3_bytes, sig, test_use_custom_curve(&custom)) != 0) {
            printf("FAIL %s: sign_with_k accepted x_R == 0\n", name);
            return 0;
        }
    }

    printf("  %s: passed\n", name);
    return 1;
}

#endif /* uECC_HAS_WEIERSTRASS && uECC_HAS_ECDSA && !uECC_SINGLE_CURVE */

int main(void) {
#if !uECC_HAS_WEIERSTRASS || !uECC_HAS_ECDSA || uECC_SINGLE_CURVE
    printf("Skipping test_sign_r_mod_n (requires multi-curve Weierstrass ECDSA build)\n");
    return 0;
#else
    int ok = 1;
    uECC_set_rng(&test_det_rng);
    printf("Testing ECDSA r = x_R mod n reduction (RECOVER_PUBKEY=%d, CT=%d, MW=%d, NO_FINAL_INV=%d, W=%d)\n",
           (int)uECC_SUPPORT_RECOVER_PUBKEY, (int)uECC_CONSTANT_TIME,
           (int)uECC_MULT_WINDOW,
           (int)uECC_VERIFY_NO_FINAL_INV, (int)uECC_WORD_SIZE);
#if uECC_SUPPORTS_secp160r1
    ok &= test_curve_r_mod_n("secp160r1", uECC_secp160r1(), 0);
#endif
#if uECC_SUPPORTS_secp192r1
    ok &= test_curve_r_mod_n("secp192r1", uECC_secp192r1(), 1);
#endif
#if uECC_SUPPORTS_secp224r1
    ok &= test_curve_r_mod_n("secp224r1", uECC_secp224r1(), 0);
#endif
/* On Harvard AVR, mont_load_const() reads curve->mont_G from Flash via pgm_read_byte(),
   so curves using a PROGMEM mont_G cannot be tested with an SRAM-synthesized generator. */
#define TEST_AVR_PROGMEM_MONT_G \
    ((uECC_PLATFORM == uECC_avr) && uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT)
#if uECC_SUPPORTS_secp256r1 && !(uECC_USE_P256_MONT && (!uECC_USE_BRAINPOOL_MONT || TEST_AVR_PROGMEM_MONT_G))
    ok &= test_curve_r_mod_n("secp256r1", uECC_secp256r1(), 0);
#endif
#if uECC_SUPPORTS_secp256k1
    ok &= test_curve_r_mod_n("secp256k1", uECC_secp256k1(), 1);
#endif
#if uECC_SUPPORTS_secp384r1
    ok &= test_curve_r_mod_n("secp384r1", uECC_secp384r1(), 1);
#endif
#if uECC_SUPPORTS_brainpoolP256r1 && !TEST_AVR_PROGMEM_MONT_G
    ok &= test_curve_r_mod_n("brainpoolP256r1", uECC_brainpoolP256r1(), 0);
#endif
#if uECC_SUPPORTS_brainpoolP384r1 && !TEST_AVR_PROGMEM_MONT_G
    ok &= test_curve_r_mod_n("brainpoolP384r1", uECC_brainpoolP384r1(), 0);
#endif
    if (!ok) {
        printf("r = x_R mod n tests FAILED\n");
        return 1;
    }
    printf("r = x_R mod n tests PASSED\n");
    return 0;
#endif
}
