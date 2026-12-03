/* Copyright 2014, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Regression test for RNG blinding requirements:
   - When uECC_CONSTANT_TIME == 0: Weierstrass secret-key operations (compute_public_key,
     shared_secret, sign_deterministic*, sign*_sha*, point_mult) MUST fail closed when
     g_rng_function is NULL or returns 0, while public operations (verify, recover,
     valid_public_key, compress/decompress) and non-keygen Curve25519 operations succeed.
   - When uECC_CONSTANT_TIME != 0: deterministic / non-keygen secret operations MUST
     succeed with g_rng_function == NULL (constant-time without RNG dependence), while
     explicit RNG failure (non-NULL RNG returning 0) and random keygen/signing fail closed. */

#include "uECC.h"
#if uECC_ENABLE_VLI_API
#include "uECC_vli.h"
#define TEST_MAX_WORDS 48
#endif

#include <stdio.h>
#include <string.h>

static uint32_t g_prng = 0x12345678u;

static int det_rng(uint8_t *dest, unsigned size) {
    unsigned i;
    for (i = 0; i < size; ++i) {
        g_prng = g_prng * 1103515245u + 12345u;
        dest[i] = (uint8_t)(g_prng >> 16);
    }
    return 1;
}

#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || uECC_SUPPORTS_secp224r1 || \
    uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 || uECC_SUPPORTS_secp384r1 || \
    uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_brainpoolP384r1
static int fail_rng(uint8_t *dest, unsigned size) {
    (void)dest;
    (void)size;
    return 0;
}
#endif

static unsigned g_rng_calls = 0;

static int count_det_rng(uint8_t *dest, unsigned size) {
    g_rng_calls++;
    return det_rng(dest, size);
}

#if uECC_SUPPORTS_x25519 || (uECC_SUPPORTS_ed25519 && uECC_ED25519_BUILTIN_SHA512)
static int zero_rng(uint8_t *dest, unsigned size) {
    g_rng_calls++;
    memset(dest, 0x00, size);
    return 1;
}

static int ff_rng(uint8_t *dest, unsigned size) {
    g_rng_calls++;
    memset(dest, 0xFF, size);
    return 1;
}

static int partial_fail_rng(uint8_t *dest, unsigned size) {
    g_rng_calls++;
    memset(dest, 0xAA, size);
    return 0;
}
#endif

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || uECC_SUPPORTS_secp224r1 || \
    uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 || uECC_SUPPORTS_secp384r1 || \
    uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_brainpoolP384r1
#define TEST_HAS_WEIERSTRASS 1
#else
#define TEST_HAS_WEIERSTRASS 0
#endif

#if TEST_HAS_WEIERSTRASS && uECC_SUPPORTS_ECDSA
/* Minimal counting dummy hash context to verify early fast-fail in sign_deterministic. */
typedef struct {
    uECC_HashContext uECC;
    unsigned calls;
    uint32_t st[8];
    uint32_t pos;
} CountingHashCtx;

static void ch_mix(uint32_t st[8]) {
    unsigned i;
    for (i = 0; i < 8u; ++i) {
        uint32_t x = st[i] ^ ((st[(i + 1u) & 7u] << 7) | (st[(i + 1u) & 7u] >> 25));
        x = (x ^ (x >> 16)) * 0x7feb352du;
        x = (x ^ (x >> 15)) * 0x846ca68bu;
        st[i] = x ^ (x >> 16) ^ st[(i + 5u) & 7u];
    }
}

static void ch_init(const uECC_HashContext *base) {
    CountingHashCtx *c = (CountingHashCtx *)base;
    unsigned i;
    c->calls++;
    c->pos = 0;
    for (i = 0; i < 8u; ++i) {
        c->st[i] = 0x6a09e667u + i * 0x9e3779b9u;
    }
}

static void ch_update(const uECC_HashContext *base, const uint8_t *msg, unsigned len) {
    CountingHashCtx *c = (CountingHashCtx *)base;
    unsigned i;
    for (i = 0; i < len; ++i) {
        c->st[(c->pos >> 2) & 7u] ^= (uint32_t)msg[i] << ((c->pos & 3u) * 8u);
        c->pos++;
        if ((c->pos & 31u) == 0u) {
            ch_mix(c->st);
        }
    }
}

static void ch_finish(const uECC_HashContext *base, uint8_t *out) {
    CountingHashCtx *c = (CountingHashCtx *)base;
    unsigned i;
    c->st[0] ^= c->pos;
    ch_mix(c->st);
    ch_mix(c->st);
    for (i = 0; i < 8u; ++i) {
        out[4u * i + 0u] = (uint8_t)(c->st[i] >> 24);
        out[4u * i + 1u] = (uint8_t)(c->st[i] >> 16);
        out[4u * i + 2u] = (uint8_t)(c->st[i] >> 8);
        out[4u * i + 3u] = (uint8_t)(c->st[i]);
    }
}
#endif

#if TEST_HAS_WEIERSTRASS
/* Even bytes (< 0x80) guarantee bit 0 == 0 so secp160r1's 161-bit order n (0x01_0000...)
   also accepts the masked value on the first try across all word sizes and endiannesses. */
static int fill_02_rng(uint8_t *dest, unsigned size) {
    g_rng_calls++;
    memset(dest, 0x02, size);
    return 1;
}

static int fill_54_rng(uint8_t *dest, unsigned size) {
    g_rng_calls++;
    memset(dest, 0x54, size);
    return 1;
}

#if uECC_ENABLE_VLI_API
static uint8_t g_fixed_z[TEST_MAX_WORDS * 8];
static unsigned g_fixed_z_len = 0;

static int fixed_z_rng(uint8_t *dest, unsigned size) {
    unsigned i;
    g_rng_calls++;
    for (i = 0; i < size; ++i) {
        dest[i] = (i < g_fixed_z_len) ? g_fixed_z[i] : 0u;
    }
    return 1;
}
#endif

static int test_weierstrass_curve(uECC_Curve c, const char *name) {
    uint8_t priv1[64], priv2[64], pub1[128], pub2[128], pub_chk[128];
    uint8_t sec_ref[64], sec_chk[64], sig[128], sig_ref[128];
    uint8_t hash[32];
    int priv_sz = uECC_curve_private_key_size(c);
    int pub_sz = uECC_curve_public_key_size(c);
    int sec_sz = pub_sz / 2;
    int i;
#if uECC_SUPPORTS_ECDSA
    uint8_t htmp[32 + 32 + 64];
    CountingHashCtx hctx;
#endif
#if uECC_SUPPORT_RECOVER_PUBKEY && uECC_SUPPORTS_ECDSA
    uint8_t recid_ref = 0xFFu, recid_chk = 0xFFu;
#endif

    (void)name;
    (void)priv_sz;
    (void)sec_sz;
    for (i = 0; i < 32; ++i) {
        hash[i] = (uint8_t)(0xA5u ^ (i * 7));
    }

    /* 1. Generate valid reference keys / secrets / signatures with working RNG. */
    uECC_set_rng(det_rng);
    CHECK(uECC_make_key(pub1, priv1, c));
    CHECK(uECC_make_key(pub2, priv2, c));
    CHECK(uECC_shared_secret(pub2, priv1, sec_ref, c));
#if uECC_SUPPORTS_ECDSA
    hctx.uECC.init_hash = ch_init;
    hctx.uECC.update_hash = ch_update;
    hctx.uECC.finish_hash = ch_finish;
    hctx.uECC.block_size = 64u;
    hctx.uECC.result_size = 32u;
    hctx.uECC.tmp = htmp;
    hctx.calls = 0;
#if uECC_SUPPORT_RECOVER_PUBKEY
    CHECK(uECC_sign_deterministic_recoverable(priv1, hash, 32u, &hctx.uECC, sig_ref, &recid_ref, c));
#else
    CHECK(uECC_sign_deterministic(priv1, hash, 32u, &hctx.uECC, sig_ref, c));
#endif
    CHECK(uECC_verify(pub1, hash, 32u, sig_ref, c));
#endif

    /* 2. Test with NULL RNG (uECC_set_rng(0)). */
    uECC_set_rng(0);

    /* Always-random APIs must fail regardless of uECC_CONSTANT_TIME. */
    CHECK(!uECC_make_key(pub_chk, priv2, c));
#if uECC_SUPPORTS_ECDSA
    CHECK(!uECC_sign(priv1, hash, 32u, sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
    CHECK(!uECC_sign_recoverable(priv1, hash, 32u, sig, &recid_chk, c));
#endif
#endif

    /* Public operations must always succeed without an RNG. */
    CHECK(uECC_valid_public_key(pub1, c));
#if uECC_SUPPORT_COMPRESSED_POINT
    {
        uint8_t comp[65];
        uECC_compress(pub1, comp, c);
        memset(pub_chk, 0, sizeof(pub_chk));
        CHECK(uECC_decompress(comp, pub_chk, c));
        CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);
    }
#endif
#if uECC_SUPPORTS_ECDSA
    CHECK(uECC_verify(pub1, hash, 32u, sig_ref, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
    memset(pub_chk, 0, sizeof(pub_chk));
    CHECK(uECC_recover_public_key(hash, 32u, sig_ref, recid_ref, pub_chk, c));
    CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);
#endif
#endif

#if !uECC_CONSTANT_TIME
    /* CT=0: RNG is mandatory for Weierstrass secret operations (fail closed). */
    CHECK(!uECC_compute_public_key(priv1, pub_chk, c));
    CHECK(!uECC_shared_secret(pub2, priv1, sec_chk, c));
#if uECC_SUPPORTS_ECDSA
    hctx.calls = 0;
    CHECK(!uECC_sign_deterministic(priv1, hash, 32u, &hctx.uECC, sig, c));
    CHECK(hctx.calls == 0); /* fast-fail before running HMAC-DRBG */
#if uECC_SUPPORT_RECOVER_PUBKEY
    hctx.calls = 0;
    CHECK(!uECC_sign_deterministic_recoverable(priv1, hash, 32u, &hctx.uECC, sig, &recid_chk, c));
    CHECK(hctx.calls == 0);
#endif
#if uECC_SUPPORTS_SHA256
    {
        const uint8_t msg[3] = {'a', 'b', 'c'};
        CHECK(!uECC_sign_sha256(priv1, msg, sizeof(msg), sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
        CHECK(!uECC_sign_recoverable_sha256(priv1, msg, sizeof(msg), sig, &recid_chk, c));
#endif
    }
#endif
#if uECC_SUPPORTS_SHA512
    {
        const uint8_t msg[3] = {'x', 'y', 'z'};
        CHECK(!uECC_sign_sha512(priv1, msg, sizeof(msg), sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
        CHECK(!uECC_sign_recoverable_sha512(priv1, msg, sizeof(msg), sig, &recid_chk, c));
#endif
    }
#endif
#endif /* uECC_SUPPORTS_ECDSA */
#if uECC_ENABLE_VLI_API
    {
        uECC_word_t pt[2 * TEST_MAX_WORDS], sc[TEST_MAX_WORDS];
        unsigned nw = uECC_curve_num_words(c);
        unsigned j;
        memset(pt, 0xCC, sizeof(pt));
        uECC_vli_clear(sc, (wordcount_t)uECC_curve_num_n_words(c));
        sc[0] = 5u;
        uECC_point_mult(pt, uECC_curve_G(c), sc, c);
        for (j = 0; j < 2u * nw; ++j) {
            CHECK(pt[j] == 0);
        }
    }
#endif

#else /* uECC_CONSTANT_TIME != 0 */
    /* CT=1: deterministic / non-keygen secret operations succeed with NULL RNG. */
    memset(pub_chk, 0, sizeof(pub_chk));
    CHECK(uECC_compute_public_key(priv1, pub_chk, c));
    CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);

    memset(sec_chk, 0, sizeof(sec_chk));
    CHECK(uECC_shared_secret(pub2, priv1, sec_chk, c));
    CHECK(memcmp(sec_ref, sec_chk, (size_t)sec_sz) == 0);

#if uECC_SUPPORTS_ECDSA
    memset(sig, 0, sizeof(sig));
    CHECK(uECC_sign_deterministic(priv1, hash, 32u, &hctx.uECC, sig, c));
    CHECK(memcmp(sig_ref, sig, (size_t)pub_sz) == 0);
    CHECK(uECC_verify(pub1, hash, 32u, sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
    memset(sig, 0, sizeof(sig));
    recid_chk = 0xFFu;
    CHECK(uECC_sign_deterministic_recoverable(priv1, hash, 32u, &hctx.uECC, sig, &recid_chk, c));
    CHECK(recid_chk == recid_ref);
    CHECK(memcmp(sig_ref, sig, (size_t)pub_sz) == 0);
#endif
#if uECC_SUPPORTS_SHA256
    {
        const uint8_t msg[3] = {'a', 'b', 'c'};
        CHECK(uECC_sign_sha256(priv1, msg, sizeof(msg), sig, c));
        CHECK(uECC_verify_sha256(pub1, msg, sizeof(msg), sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
        recid_chk = 0xFFu;
        CHECK(uECC_sign_recoverable_sha256(priv1, msg, sizeof(msg), sig, &recid_chk, c));
        CHECK(uECC_recover_public_key_sha256(msg, sizeof(msg), sig, recid_chk, pub_chk, c));
        CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);
#endif
    }
#endif
#if uECC_SUPPORTS_SHA512
    {
        const uint8_t msg[3] = {'x', 'y', 'z'};
        CHECK(uECC_sign_sha512(priv1, msg, sizeof(msg), sig, c));
        CHECK(uECC_verify_sha512(pub1, msg, sizeof(msg), sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
        recid_chk = 0xFFu;
        CHECK(uECC_sign_recoverable_sha512(priv1, msg, sizeof(msg), sig, &recid_chk, c));
        CHECK(uECC_recover_public_key_sha512(msg, sizeof(msg), sig, recid_chk, pub_chk, c));
        CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);
#endif
    }
#endif
#endif /* uECC_SUPPORTS_ECDSA */
#if uECC_ENABLE_VLI_API
    {
        uECC_word_t pt[2 * TEST_MAX_WORDS], sc[TEST_MAX_WORDS];
        uECC_vli_clear(sc, (wordcount_t)uECC_curve_num_n_words(c));
        sc[0] = 5u;
        uECC_point_mult(pt, uECC_curve_G(c), sc, c);
        CHECK(uECC_valid_point(pt, c));
    }
#endif
#endif /* uECC_CONSTANT_TIME */

    /* 3. Test with a non-NULL RNG that fails (returns 0): must fail closed under both CT=0 and CT=1. */
    uECC_set_rng(fail_rng);
    CHECK(!uECC_make_key(pub_chk, priv2, c));
    CHECK(!uECC_compute_public_key(priv1, pub_chk, c));
    CHECK(!uECC_shared_secret(pub2, priv1, sec_chk, c));
#if uECC_SUPPORTS_ECDSA
    CHECK(!uECC_sign(priv1, hash, 32u, sig, c));
    CHECK(!uECC_sign_deterministic(priv1, hash, 32u, &hctx.uECC, sig, c));
#endif

    /* 4. Verify Z-randomization invariance and RNG invocation across contrasting Z values
          (including Brainpool and P-256 Montgomery-domain curves). */
    {
        const uECC_RNG_Function z_rngs[3] = { fill_02_rng, fill_54_rng, count_det_rng };
        unsigned r;
        for (r = 0; r < 3u; ++r) {
            uECC_set_rng(z_rngs[r]);
            g_rng_calls = 0;
            memset(pub_chk, 0, sizeof(pub_chk));
            CHECK(uECC_compute_public_key(priv1, pub_chk, c));
            CHECK(g_rng_calls >= 1u);
            CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);

            g_rng_calls = 0;
            memset(sec_chk, 0, sizeof(sec_chk));
            CHECK(uECC_shared_secret(pub2, priv1, sec_chk, c));
            CHECK(g_rng_calls >= 1u);
            CHECK(memcmp(sec_ref, sec_chk, (size_t)sec_sz) == 0);
#if uECC_SUPPORTS_ECDSA
            g_rng_calls = 0;
            memset(sig, 0, sizeof(sig));
            CHECK(uECC_sign_deterministic(priv1, hash, 32u, &hctx.uECC, sig, c));
            CHECK(g_rng_calls >= 2u); /* Z blinding + k blinding */
            CHECK(memcmp(sig_ref, sig, (size_t)pub_sz) == 0);
#endif
        }
#if uECC_ENABLE_VLI_API
        {
            wordcount_t nw = (wordcount_t)uECC_curve_num_words(c);
            wordcount_t nnw = (wordcount_t)uECC_curve_num_n_words(c);
            const uECC_word_t *p = uECC_curve_p(c);
            uECC_word_t z_val[TEST_MAX_WORDS], tmp_w[TEST_MAX_WORDS];
            uECC_word_t sc[TEST_MAX_WORDS], pt_ref[2 * TEST_MAX_WORDS], pt_chk[2 * TEST_MAX_WORDS];
            unsigned t;
            uECC_vli_clear(sc, nnw);
            sc[0] = 5u;
            uECC_set_rng(det_rng);
            uECC_point_mult(pt_ref, uECC_curve_G(c), sc, c);
            CHECK(uECC_valid_point(pt_ref, c));

            /* Boundary Z values: 1, p - 1, (p - 1) / 2, and (-p) mod 2^(W*nw) (= R mod p for
               Montgomery curves: Brainpool P256r1/P384r1 and secp256r1). */
            for (t = 0; t < 4u; ++t) {
                uECC_vli_clear(z_val, nw);
                if (t == 0u) {
                    z_val[0] = 1u;
                } else if (t == 1u) {
                    uECC_vli_clear(tmp_w, nw);
                    tmp_w[0] = 1u;
                    uECC_vli_sub(z_val, p, tmp_w, nw);
                } else if (t == 2u) {
                    uECC_vli_set(z_val, p, nw);
                    uECC_vli_rshift1(z_val, nw);
                } else {
                    uECC_vli_clear(tmp_w, nw);
                    uECC_vli_sub(z_val, tmp_w, p, nw);
                    if (uECC_vli_isZero(z_val, nw) || uECC_vli_cmp(p, z_val, nw) != 1) {
                        continue;
                    }
                }
                g_fixed_z_len = (unsigned)nw * (unsigned)sizeof(uECC_word_t);
                memcpy(g_fixed_z, z_val, g_fixed_z_len);
                uECC_set_rng(fixed_z_rng);

                g_rng_calls = 0;
                memset(pub_chk, 0, sizeof(pub_chk));
                CHECK(uECC_compute_public_key(priv1, pub_chk, c));
                CHECK(g_rng_calls >= 1u);
                CHECK(memcmp(pub1, pub_chk, (size_t)pub_sz) == 0);

                g_rng_calls = 0;
                memset(sec_chk, 0, sizeof(sec_chk));
                CHECK(uECC_shared_secret(pub2, priv1, sec_chk, c));
                CHECK(g_rng_calls >= 1u);
                CHECK(memcmp(sec_ref, sec_chk, (size_t)sec_sz) == 0);

                g_rng_calls = 0;
                memset(pt_chk, 0, sizeof(pt_chk));
                uECC_point_mult(pt_chk, uECC_curve_G(c), sc, c);
                CHECK(g_rng_calls >= 1u);
                CHECK(uECC_vli_equal(pt_ref, pt_chk, (wordcount_t)(2 * nw)));
            }
        }
#endif
    }

    /* Restore working RNG for any subsequent tests. */
    uECC_set_rng(det_rng);
    return 0;
}
#endif /* TEST_HAS_WEIERSTRASS */

int main(void) {
#if defined(uECC_POSIX) && !uECC_POSIX
    /* M10 regression: -DuECC_POSIX=0 must disable the POSIX default RNG. */
    CHECK(uECC_get_rng() == 0);
#elif (defined(uECC_POSIX) && uECC_POSIX) || \
    (!defined(uECC_POSIX) && (defined(unix) || defined(__linux__) || defined(__unix__) || \
     defined(__unix) || (defined(__APPLE__) && defined(__MACH__))))
    /* M10 regression: POSIX default RNG must be installed, handle size==0, and yield fresh bytes. */
    {
        uECC_RNG_Function def_rng = uECC_get_rng();
        uint8_t r1[32], r2[32];
        CHECK(def_rng != 0);
        CHECK(def_rng(r1, 0u) == 1);
        CHECK(def_rng(r1, 32u) == 1);
        CHECK(def_rng(r2, 32u) == 1);
        CHECK(memcmp(r1, r2, 32u) != 0);
    }
#endif
#if uECC_SUPPORTS_secp160r1
    if (test_weierstrass_curve(uECC_secp160r1(), "secp160r1")) return 1;
#endif
#if uECC_SUPPORTS_secp192r1
    if (test_weierstrass_curve(uECC_secp192r1(), "secp192r1")) return 1;
#endif
#if uECC_SUPPORTS_secp224r1
    if (test_weierstrass_curve(uECC_secp224r1(), "secp224r1")) return 1;
#endif
#if uECC_SUPPORTS_secp256r1
    if (test_weierstrass_curve(uECC_secp256r1(), "secp256r1")) return 1;
#endif
#if uECC_SUPPORTS_secp256k1
    if (test_weierstrass_curve(uECC_secp256k1(), "secp256k1")) return 1;
#endif
#if uECC_SUPPORTS_secp384r1
    if (test_weierstrass_curve(uECC_secp384r1(), "secp384r1")) return 1;
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    if (test_weierstrass_curve(uECC_brainpoolP256r1(), "brainpoolP256r1")) return 1;
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (test_weierstrass_curve(uECC_brainpoolP384r1(), "brainpoolP384r1")) return 1;
#endif

#if uECC_SUPPORTS_x25519
    {
        static const uint8_t u_zero[32] = {0};
        static const uint8_t u_p[32] = {
            0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f
        };
        static const uint8_t u_p9[32] = {
            0xf6,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f
        };
        const uECC_RNG_Function rngs[4] = { partial_fail_rng, zero_rng, ff_rng, count_det_rng };
        uint8_t sk1[32], pk1[32], sk2[32], pk2[32], ss1[32], ss2[32], chk[32];
        unsigned r;
        memset(sk1, 0x11, 32);
        memset(sk2, 0x22, 32);
        /* X25519 public_key and shared_secret never require an RNG (even at CT=0),
           falling back to Z = 1 if unset or if the RNG fails. */
        uECC_set_rng(0);
        CHECK(!uECC_x25519_make_key(pk1, sk1));
        uECC_x25519_public_key(sk1, pk1);
        uECC_x25519_public_key(sk2, pk2);
        CHECK(uECC_x25519_shared_secret(pk2, sk1, ss1));
        CHECK(uECC_x25519_shared_secret(pk1, sk2, ss2));
        CHECK(memcmp(ss1, ss2, 32) == 0);
        CHECK(!uECC_x25519_shared_secret(u_zero, sk1, chk));
        CHECK(memcmp(chk, u_zero, 32) == 0);
        CHECK(!uECC_x25519_shared_secret(u_p, sk1, chk));
        CHECK(memcmp(chk, u_zero, 32) == 0);
        CHECK(uECC_x25519_shared_secret(u_p9, sk1, chk));
        CHECK(memcmp(chk, pk1, 32) == 0);

        /* Opportunistic projective Z randomization: RNG is invoked when set and outputs match
           NULL-RNG results across failing, all-0x00 (z=1), all-0xFF (z=2^254-1), and PRNG. */
        for (r = 0; r < 4u; ++r) {
            uECC_set_rng(rngs[r]);
            if (r <= 1u) {
                /* Failing RNG (r==0) and broken all-zero RNG (r==1) must both fail make_key. */
                CHECK(!uECC_x25519_make_key(chk, sk1));
                memset(sk1, 0x11, 32);
            } else {
                uint8_t gen_sk[32], gen_pk[32];
                CHECK(uECC_x25519_make_key(gen_pk, gen_sk));
                uECC_x25519_public_key(gen_sk, chk);
                CHECK(memcmp(gen_pk, chk, 32) == 0);
            }
            g_rng_calls = 0;
            uECC_x25519_public_key(sk1, chk);
            CHECK(g_rng_calls == 1u);
            CHECK(memcmp(chk, pk1, 32) == 0);

            g_rng_calls = 0;
            CHECK(uECC_x25519_shared_secret(pk2, sk1, chk));
            CHECK(g_rng_calls == 1u);
            CHECK(memcmp(chk, ss1, 32) == 0);

            g_rng_calls = 0;
            CHECK(!uECC_x25519_shared_secret(u_zero, sk1, chk));
            CHECK(g_rng_calls == 1u);
            CHECK(memcmp(chk, u_zero, 32) == 0);

            g_rng_calls = 0;
            CHECK(!uECC_x25519_shared_secret(u_p, sk1, chk));
            CHECK(g_rng_calls == 1u);
            CHECK(memcmp(chk, u_zero, 32) == 0);

            g_rng_calls = 0;
            CHECK(uECC_x25519_shared_secret(u_p9, sk1, chk));
            CHECK(g_rng_calls == 1u);
            CHECK(memcmp(chk, pk1, 32) == 0);
        }
        uECC_set_rng(det_rng);
    }
#endif

#if uECC_SUPPORTS_ed25519 && uECC_ED25519_BUILTIN_SHA512
    {
        const uECC_RNG_Function rngs[4] = { partial_fail_rng, zero_rng, ff_rng, count_det_rng };
        uint8_t sk[32], pk[32], pk_chk[32], sig[64], sig_chk[64];
        const uint8_t msg[4] = {'t', 'e', 's', 't'};
        unsigned r;
        memset(sk, 0x33, 32);
        /* Ed25519 public_key, sign, and verify never require an RNG (even at CT=0),
           falling back to Z = 1 if unset or if the RNG fails. */
        uECC_set_rng(0);
        CHECK(!uECC_ed25519_make_key(pk, sk));
        uECC_ed25519_public_key(sk, pk);
        uECC_ed25519_sign(sk, msg, sizeof(msg), sig);
        CHECK(uECC_ed25519_verify(pk, msg, sizeof(msg), sig));
        uECC_ed25519_sign_with_public_key(sk, pk, msg, sizeof(msg), sig_chk);
        CHECK(memcmp(sig_chk, sig, 64) == 0);

        /* Opportunistic projective Z randomization across failing, all-0x00, all-0xFF, and PRNG. */
        for (r = 0; r < 4u; ++r) {
            uECC_set_rng(rngs[r]);
            if (r <= 1u) {
                /* Failing RNG (r==0) and broken all-zero RNG (r==1) must both fail make_key. */
                CHECK(!uECC_ed25519_make_key(pk_chk, sk));
                memset(sk, 0x33, 32);
            } else {
                uint8_t gen_sk[32], gen_pk[32];
                CHECK(uECC_ed25519_make_key(gen_pk, gen_sk));
                uECC_ed25519_public_key(gen_sk, pk_chk);
                CHECK(memcmp(gen_pk, pk_chk, 32) == 0);
            }
            g_rng_calls = 0;
            uECC_ed25519_public_key(sk, pk_chk);
            CHECK(g_rng_calls == 1u);
            CHECK(memcmp(pk_chk, pk, 32) == 0);

            g_rng_calls = 0;
            uECC_ed25519_sign(sk, msg, sizeof(msg), sig_chk);
            CHECK(g_rng_calls == 2u); /* A = [a]B and R = [r]B */
            CHECK(memcmp(sig_chk, sig, 64) == 0);

            g_rng_calls = 0;
            uECC_ed25519_sign_with_public_key(sk, pk, msg, sizeof(msg), sig_chk);
            CHECK(g_rng_calls == 1u); /* R = [r]B only */
            CHECK(memcmp(sig_chk, sig, 64) == 0);

            /* Public verification must not consume RNG. */
            g_rng_calls = 0;
            CHECK(uECC_ed25519_verify(pk, msg, sizeof(msg), sig_chk));
            CHECK(g_rng_calls == 0u);
        }
#if uECC_SUPPORTS_x25519
        {
            uint8_t xpk[32];
            uECC_set_rng(0);
            CHECK(uECC_ed25519_public_key_to_x25519(pk, xpk));
        }
#endif
        uECC_set_rng(det_rng);
    }
#endif

    printf("test_rng_requirement OK (CT=%d)\n", (int)uECC_CONSTANT_TIME);
    return 0;
}
