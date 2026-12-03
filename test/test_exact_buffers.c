/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Exact-size and unaligned buffer regression test for public Weierstrass APIs
   across all word sizes.

   Every caller-visible buffer is allocated with malloc() at the exact byte size
   documented by uECC_curve_private_key_size() / uECC_curve_public_key_size()
   (no trailing slack) so AddressSanitizer traps any over-read or over-write,
   particularly for non-word-aligned curves (secp160r1 and secp224r1). */

#include "uECC.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAILED %s line %d: %s\n", name, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

static uint32_t g_prng = 0x13579BDFu;
static int det_rng(uint8_t *dest, unsigned size) {
    while (size--) {
        g_prng = g_prng * 1664525u + 1013904223u;
        *dest++ = (uint8_t)(g_prng >> 24);
    }
    return 1;
}

/* Fill a stack frame with a known byte pattern before calling uECC_shared_secret()
   so uninitialized stack words produce different results across calls. */
static void dirty_stack(uint8_t fill) {
    volatile uint8_t buf[512];
    unsigned i;
    for (i = 0; i < sizeof(buf); ++i) {
        buf[i] = fill;
    }
}

static int test_curve_aligned(uECC_Curve c, const char *name, size_t misalign) {
    size_t priv_sz = (size_t)uECC_curve_private_key_size(c);
    size_t pub_sz = (size_t)uECC_curve_public_key_size(c);
    size_t sec_sz = pub_sz / 2u;
    size_t comp_sz = sec_sz + 1u;

    uint8_t *priv1_raw = (uint8_t *)malloc(priv_sz + misalign);
    uint8_t *priv2_raw = (uint8_t *)malloc(priv_sz + misalign);
    uint8_t *pub1_raw = (uint8_t *)malloc(pub_sz + misalign);
    uint8_t *pub2_raw = (uint8_t *)malloc(pub_sz + misalign);
    uint8_t *pubc_raw = (uint8_t *)malloc(pub_sz + misalign);
    uint8_t *wire_raw = (uint8_t *)malloc(pub_sz + misalign);
    uint8_t *sec1_raw = (uint8_t *)malloc(sec_sz + misalign);
    uint8_t *sec2_raw = (uint8_t *)malloc(sec_sz + misalign);
    uint8_t *sig_raw = (uint8_t *)malloc(pub_sz + misalign);
    uint8_t *comp_raw = (uint8_t *)malloc(comp_sz + misalign);
    uint8_t *hash_raw = (uint8_t *)malloc(32u + misalign);
    uint8_t *priv1, *priv2, *pub1, *pub2, *pubc, *wire, *sec1, *sec2, *sig, *comp, *hash;
    int rc = 0;

    if (!priv1_raw || !priv2_raw || !pub1_raw || !pub2_raw || !pubc_raw || !wire_raw ||
        !sec1_raw || !sec2_raw || !sig_raw || !comp_raw || !hash_raw) {
        fprintf(stderr, "FAILED %s: malloc returned NULL\n", name);
        return 1;
    }
    priv1 = priv1_raw + misalign;
    priv2 = priv2_raw + misalign;
    pub1 = pub1_raw + misalign;
    pub2 = pub2_raw + misalign;
    pubc = pubc_raw + misalign;
    wire = wire_raw + misalign;
    sec1 = sec1_raw + misalign;
    sec2 = sec2_raw + misalign;
    sig = sig_raw + misalign;
    comp = comp_raw + misalign;
    hash = hash_raw + misalign;
    memset(hash, 0x33, 32u);

    /* 1. Key generation and public-key computation into exact-size buffers. */
    CHECK(uECC_make_key(pub1, priv1, c));
    CHECK(uECC_make_key(pub2, priv2, c));
    CHECK(uECC_valid_public_key(pub1, c));
    CHECK(uECC_valid_public_key(pub2, c));
    CHECK(uECC_compute_public_key(priv1, pubc, c));
    CHECK(memcmp(pub1, pubc, pub_sz) == 0);

    /* 2. Random-key ECDH symmetry. */
    dirty_stack(0x00u);
    CHECK(uECC_shared_secret(pub2, priv1, sec1, c));
    dirty_stack(0xA5u);
    CHECK(uECC_shared_secret(pub1, priv2, sec2, c));
    CHECK(memcmp(sec1, sec2, sec_sz) == 0);

    /* 3. Fixed-scalar ECDH (dA=5, dB=7) with contrasting stack patterns and
       reference vector verification for secp160r1. */
    {
        uint8_t *dA = (uint8_t *)calloc(1u, priv_sz);
        uint8_t *dB = (uint8_t *)calloc(1u, priv_sz);
        uint8_t *pA = (uint8_t *)malloc(pub_sz);
        uint8_t *pB = (uint8_t *)malloc(pub_sz);
        uint8_t *sAB0 = (uint8_t *)malloc(sec_sz);
        uint8_t *sBA0 = (uint8_t *)malloc(sec_sz);
        uint8_t *sAB1 = (uint8_t *)malloc(sec_sz);
        uint8_t *sBA1 = (uint8_t *)malloc(sec_sz);
        CHECK(dA && dB && pA && pB && sAB0 && sBA0 && sAB1 && sBA1);

        dA[priv_sz - 1u] = 5u;
        dB[priv_sz - 1u] = 7u;
        CHECK(uECC_compute_public_key(dA, pA, c));
        CHECK(uECC_compute_public_key(dB, pB, c));

        dirty_stack(0x00u);
        CHECK(uECC_shared_secret(pB, dA, sAB0, c));
        dirty_stack(0x00u);
        CHECK(uECC_shared_secret(pA, dB, sBA0, c));
        dirty_stack(0xA5u);
        CHECK(uECC_shared_secret(pB, dA, sAB1, c));
        dirty_stack(0x5Au);
        CHECK(uECC_shared_secret(pA, dB, sBA1, c));

        CHECK(memcmp(sAB0, sBA0, sec_sz) == 0);
        CHECK(memcmp(sAB0, sAB1, sec_sz) == 0);
        CHECK(memcmp(sAB0, sBA1, sec_sz) == 0);

        if (priv_sz == 21u) {
            /* Known secp160r1 x-coordinate of 35 * G (big-endian). */
            static const uint8_t p160_ref_be[20] = {
                0xc4, 0xf8, 0x5d, 0x0d, 0xb2, 0xaa, 0xf7, 0xb6, 0x0f, 0x1e,
                0x9b, 0xca, 0xab, 0x58, 0x3d, 0x2b, 0xd2, 0xbc, 0xa5, 0x26
            };
            size_t j;
            for (j = 0; j < 20u; ++j) {
                CHECK(sAB0[j] == p160_ref_be[j]);
            }

            /* Exercise secp160r1's 161st private-key bit (byte 0 in big-endian). */
            memset(dA, 0, priv_sz);
            dA[0] = 0x01u;
            dA[20] = 0x56u;
            CHECK(uECC_compute_public_key(dA, pA, c));
            dirty_stack(0xA5u);
            CHECK(uECC_shared_secret(pB, dA, sAB0, c));
            dirty_stack(0x5Au);
            CHECK(uECC_shared_secret(pA, dB, sBA0, c));
            CHECK(memcmp(sAB0, sBA0, sec_sz) == 0);

            /* Scalar >= n must be rejected by compute_public_key(). */
            memset(dA, 0xFF, priv_sz);
            CHECK(!uECC_compute_public_key(dA, pA, c));
        }

        free(dA); free(dB); free(pA); free(pB);
        free(sAB0); free(sBA0); free(sAB1); free(sBA1);
    }

#if uECC_SUPPORT_COMPRESSED_POINT
    /* 4. Compression/decompression round-trip exercising both 0x02 and 0x03 prefixes. */
    {
        int saw02 = 0, saw03 = 0, i;
        for (i = 0; i < 64 && !(saw02 && saw03); ++i) {
            CHECK(uECC_make_key(pubc, priv1, c));
            uECC_compress(pubc, comp, c);
            if (comp[0] == 0x02u) {
                saw02 = 1;
            } else if (comp[0] == 0x03u) {
                saw03 = 1;
            } else {
                CHECK(0);
            }
            memset(wire, 0xCC, pub_sz);
            CHECK(uECC_decompress(comp, wire, c));
            CHECK(memcmp(pubc, wire, pub_sz) == 0);
        }
        CHECK(saw02 && saw03);
    }
#endif

#if uECC_SUPPORTS_ECDSA
    /* 5. ECDSA signing and verification directly AND after an exact-size transport copy. */
    CHECK(uECC_compute_public_key(priv1, pub1, c));
    CHECK(uECC_sign(priv1, hash, 32u, sig, c));
    CHECK(uECC_verify(pub1, hash, 32u, sig, c));
    memcpy(wire, pub1, pub_sz);
    CHECK(uECC_verify(wire, hash, 32u, sig, c));

#if uECC_SUPPORT_RECOVER_PUBKEY
    {
        uint8_t recid = 0xFFu;
        CHECK(uECC_sign_recoverable(priv1, hash, 32u, sig, &recid, c));
        CHECK(recid <= 3u);
        memset(wire, 0xCC, pub_sz);
        CHECK(uECC_recover_public_key(hash, 32u, sig, recid, wire, c));
        CHECK(memcmp(pub1, wire, pub_sz) == 0);
#if uECC_SUPPORT_NORMALIZE_SIGNATURE
        CHECK(uECC_normalize_signature(sig, &recid, c));
        memset(wire, 0xCC, pub_sz);
        CHECK(uECC_recover_public_key(hash, 32u, sig, recid, wire, c));
        CHECK(memcmp(pub1, wire, pub_sz) == 0);
#endif
    }
#elif uECC_SUPPORT_NORMALIZE_SIGNATURE
    CHECK(uECC_normalize_signature(sig, NULL, c));
    CHECK(uECC_verify(wire, hash, 32u, sig, c));
#endif

#if uECC_SUPPORTS_SHA256
    {
        uECC_SHA256_HashContext hctx;
        uint8_t msg[3] = { 'a', 'b', 'c' };
        uECC_SHA256_HashContext_init(&hctx);
        CHECK(uECC_sign_deterministic(priv1, hash, 32u, &hctx.uECC, sig, c));
        CHECK(uECC_verify(wire, hash, 32u, sig, c));
        CHECK(uECC_sign_sha256(priv1, msg, sizeof(msg), sig, c));
        CHECK(uECC_verify_sha256(wire, msg, sizeof(msg), sig, c));
#if uECC_SUPPORT_RECOVER_PUBKEY
        {
            uint8_t recid = 0xFFu;
            CHECK(uECC_sign_deterministic_recoverable(priv1, hash, 32u, &hctx.uECC, sig, &recid, c));
            memset(pubc, 0xCC, pub_sz);
            CHECK(uECC_recover_public_key(hash, 32u, sig, recid, pubc, c));
            CHECK(memcmp(pub1, pubc, pub_sz) == 0);
        }
#endif
    }
#endif

#if uECC_SUPPORTS_SHA512
    {
        uECC_SHA512_HashContext hctx512;
        uint8_t msg[3] = { 'x', 'y', 'z' };
        uECC_SHA512_HashContext_init(&hctx512);
        CHECK(uECC_sign_deterministic(priv1, hash, 32u, &hctx512.uECC, sig, c));
        CHECK(uECC_verify(wire, hash, 32u, sig, c));
        CHECK(uECC_sign_sha512(priv1, msg, sizeof(msg), sig, c));
        CHECK(uECC_verify_sha512(wire, msg, sizeof(msg), sig, c));
    }
#endif
#endif /* uECC_SUPPORTS_ECDSA */

    free(priv1_raw); free(priv2_raw); free(pub1_raw); free(pub2_raw); free(pubc_raw);
    free(wire_raw); free(sec1_raw); free(sec2_raw); free(sig_raw); free(comp_raw); free(hash_raw);
    return rc;
}

static int test_curve(uECC_Curve c, const char *name) {
    if (test_curve_aligned(c, name, 0u)) return 1;
    if (test_curve_aligned(c, name, 1u)) return 1;
    return 0;
}

int main(void) {
    uECC_set_rng(det_rng);

#if uECC_SUPPORTS_secp160r1
    if (test_curve(uECC_secp160r1(), "secp160r1")) return 1;
#endif
#if uECC_SUPPORTS_secp192r1
    if (test_curve(uECC_secp192r1(), "secp192r1")) return 1;
#endif
#if uECC_SUPPORTS_secp224r1
    if (test_curve(uECC_secp224r1(), "secp224r1")) return 1;
#endif
#if uECC_SUPPORTS_secp256r1
    if (test_curve(uECC_secp256r1(), "secp256r1")) return 1;
#endif
#if uECC_SUPPORTS_secp256k1
    if (test_curve(uECC_secp256k1(), "secp256k1")) return 1;
#endif
#if uECC_SUPPORTS_secp384r1
    if (test_curve(uECC_secp384r1(), "secp384r1")) return 1;
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    if (test_curve(uECC_brainpoolP256r1(), "brainpoolP256r1")) return 1;
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (test_curve(uECC_brainpoolP384r1(), "brainpoolP384r1")) return 1;
#endif

    printf("test_exact_buffers OK\n");
    return 0;
}
